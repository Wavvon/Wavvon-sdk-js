// Screen-share streams over WebRTC through the hub (screen-share-sfu.md).
//
// A sharer publishes each stream to the hub over its own peer connection; a
// viewer opens a receive-only connection per stream it watches, and the hub
// forwards the publisher's frames and asks it for keyframes when a viewer
// needs one. The hub is ICE-lite and answers with its host candidates, so no
// STUN or TURN server is configured, and it has no trickle: an offer goes out
// whole, candidates included. Signalling rides the hub's main socket.
//
// Browser only: it carries the platform's MediaStream.

import { attach, iceGatheringComplete, type PeerCtor, type Signal, type SignalSend } from "./rtcSignal.js";

const ANSWER_TIMEOUT_MS = 15_000;

export type StreamRole = "publish" | "view";

interface Pending {
  resolve: (sdp: string) => void;
  reject: (err: Error) => void;
  timer: ReturnType<typeof setTimeout>;
}

export interface StreamRtcOptions {
  /** A connection that failed after it was set up: open a view again, or tell
   *  a sharer its stream stopped reaching the hub. */
  onFailed?: (streamId: string, role: StreamRole) => void;
  /** Default `globalThis.RTCPeerConnection`. */
  peer?: PeerCtor;
}

export interface ShareOptions {
  /** Default `screen`. */
  kind?: "screen" | "webcam";
  /** What the encoder is held to. The hub enforces its own ceiling too. */
  maxKbps?: number;
  /** What the stream tells the hub it will send, checked against the hub's `stream_limits`. */
  declared?: { width?: number; height?: number; fps?: number; kbps?: number; audience?: string };
  streamId?: string;
  /** Once, however the stream ended. */
  onEnded?: () => void;
  /** An estimate in kbit/s, once a second. */
  onBitrate?: (kbps: number) => void;
}

export interface SharedStream {
  readonly streamId: string;
  readonly media: MediaStream;
  /** Settles once the media reaches the hub; rejects when the hub refused it, after ending the stream. */
  readonly ready: Promise<void>;
  /** Ends the stream and stops its tracks. */
  stop(): void;
}

// crypto.randomUUID needs a secure context, which a hub on plain http is not.
function randomId(): string {
  return globalThis.crypto?.randomUUID?.() ?? `s-${Date.now()}-${Math.floor(Math.random() * 1e9)}`;
}

export class StreamRtc {
  private readonly conns = new Map<string, RTCPeerConnection>();
  private readonly pending = new Map<string, Pending>();
  /** Why the hub refused the last announcement. It names no stream, and the offer that follows fails for a reason that explains nothing. */
  private startRefusal: Error | undefined;

  private readonly send: SignalSend;
  private readonly unsubscribe: () => void;

  constructor(signal: Signal, private readonly options: StreamRtcOptions = {}) {
    [this.send, this.unsubscribe] = attach(signal, (msg) => void this.handle(msg));
  }

  /**
   * Announces `media` as a stream in `channelId` and publishes it. The stream
   * ends with `stop()`, when its video track ends (the browser's own "stop
   * sharing") or when publishing fails.
   */
  share(channelId: string, media: MediaStream, options: ShareOptions = {}): SharedStream {
    const { kind = "screen", maxKbps, declared, onEnded, onBitrate } = options;
    const streamId = options.streamId ?? randomId();
    const video = media.getVideoTracks()[0];
    // A screen keeps its sharpness and gives up frames under pressure; a
    // camera the other way round.
    if (video) video.contentHint = kind === "screen" ? "detail" : "motion";
    let stopped = false;
    let meter: ReturnType<typeof setInterval> | undefined;
    const stop = () => {
      if (stopped) return;
      stopped = true;
      clearInterval(meter);
      video?.removeEventListener("ended", stop);
      this.closePublish(streamId);
      for (const track of media.getTracks()) track.stop();
      try {
        this.send({ type: "screen_share_stop", channel_id: channelId, stream_id: streamId });
      } catch {
        // The socket is gone, and the hub ended the stream with it.
      }
      onEnded?.();
    };
    const published = async () => {
      this.startRefusal = undefined;
      try {
        this.send({ type: "subscribe", channel_id: channelId });
        this.send({
          type: "screen_share_start",
          channel_id: channelId,
          stream_id: streamId,
          kind,
          mime: "video/vp8",
          has_audio: media.getAudioTracks().length > 0,
          ...declared,
        });
        await this.publish(streamId, media, maxKbps);
      } catch (e) {
        if (stopped) return;
        stop();
        throw this.startRefusal ?? e;
      }
      if (!onBitrate || stopped) return;
      let last = 0;
      let lastAt = performance.now();
      meter = setInterval(() => {
        void this.bytesSent(streamId).then((bytes) => {
          const now = performance.now();
          if (bytes >= last && now > lastAt) onBitrate(Math.round(((bytes - last) * 8) / (now - lastAt)));
          last = bytes;
          lastAt = now;
        });
      }, 1000);
    };
    video?.addEventListener("ended", stop);
    const ready = published();
    // `onEnded` says it too: a caller that only listens there is not an unhandled rejection.
    ready.catch(() => {});
    return { streamId, media, ready, stop };
  }

  /** Sends a stream's tracks to the hub: its first video track, and its
   *  first audio track if it has one. The encoder is held to `maxKbps`, the
   *  bitrate the stream declared, which the hub enforces too. */
  async publish(streamId: string, stream: MediaStream, maxKbps?: number): Promise<void> {
    const pc = this.open("publish", streamId);
    const video = stream.getVideoTracks()[0];
    const audio = stream.getAudioTracks()[0];
    const sender = video ? pc.addTransceiver(video, { direction: "sendonly", streams: [stream] }).sender : null;
    if (audio) pc.addTransceiver(audio, { direction: "sendonly", streams: [stream] });
    await this.negotiate(pc, "publish", streamId);
    if (sender && maxKbps) {
      const params = sender.getParameters();
      if (params.encodings?.[0]) {
        params.encodings[0].maxBitrate = maxKbps * 1000;
        await sender.setParameters(params).catch(() => { /* the hub's cap still holds */ });
      }
    }
  }

  /** Opens a stream; the returned MediaStream fills as its tracks arrive. */
  async view(streamId: string, hasAudio: boolean): Promise<MediaStream> {
    const pc = this.open("view", streamId);
    const media = new MediaStream();
    pc.addEventListener("track", (e) => media.addTrack(e.track));
    pc.addTransceiver("video", { direction: "recvonly" });
    if (hasAudio) pc.addTransceiver("audio", { direction: "recvonly" });
    await this.negotiate(pc, "view", streamId);
    return media;
  }

  /** Bytes the publishing connection has sent, for a bitrate readout. */
  async bytesSent(streamId: string): Promise<number> {
    const pc = this.conns.get(key("publish", streamId));
    if (!pc) return 0;
    let bytes = 0;
    (await pc.getStats()).forEach((s: { type?: string; bytesSent?: number }) => {
      if (s.type === "outbound-rtp") bytes += s.bytesSent ?? 0;
    });
    return bytes;
  }

  closeView(streamId: string): void {
    if (!this.drop("view", streamId)) return;
    try {
      this.send({ type: "stream_view_close", stream_id: streamId });
    } catch {
      // The socket is gone, and the hub closed the view with it.
    }
  }

  /** The publishing connection only; ending the stream itself is
   *  `screen_share_stop`, which closes it on the hub too. */
  closePublish(streamId: string): void {
    this.drop("publish", streamId);
  }

  /** Closes every connection. This object can still be used afterwards. */
  closeAll(): void {
    for (const key of [...this.conns.keys()]) {
      const [role, streamId] = splitKey(key);
      if (role === "view") this.closeView(streamId);
      else this.closePublish(streamId);
    }
  }

  /** Closes every connection and stops listening to the `EventStream`. */
  dispose(): void {
    this.closeAll();
    this.unsubscribe();
  }

  /** Feeds a hub message; true when it was one of ours. Only for a `send` function: an `EventStream` is listened to. */
  handle(msg: Record<string, unknown>): boolean {
    if (msg.type === "error" && msg.context === "screen_share_start") {
      this.startRefusal = new Error(String(msg.message ?? "refused"));
      return [...this.conns.keys()].some((k) => splitKey(k)[0] === "publish");
    }
    const streamId = typeof msg.stream_id === "string" ? msg.stream_id : null;
    if (!streamId) return false;
    if (msg.type === "stream_publish_answer" || msg.type === "stream_view_answer") {
      const role: StreamRole = msg.type === "stream_publish_answer" ? "publish" : "view";
      this.settle(key(role, streamId), (p) => p.resolve(String(msg.sdp ?? "")));
      return true;
    }
    if (msg.type === "stream_rtc_error") {
      // The error names the stream, not the offer: it fails whichever is
      // waiting, and an offer that was not waiting has nothing to fail.
      const err = new Error(String(msg.message ?? msg.type));
      for (const role of ["publish", "view"] as const) {
        this.settle(key(role, streamId), (p) => p.reject(err));
      }
      return true;
    }
    return false;
  }

  private open(role: StreamRole, streamId: string): RTCPeerConnection {
    this.drop(role, streamId);
    const pc = new (this.options.peer ?? RTCPeerConnection)();
    const k = key(role, streamId);
    this.conns.set(k, pc);
    pc.addEventListener("connectionstatechange", () => {
      if (pc.connectionState !== "failed" || this.conns.get(k) !== pc) return;
      this.drop(role, streamId);
      this.options.onFailed?.(streamId, role);
    });
    return pc;
  }

  private drop(role: StreamRole, streamId: string): boolean {
    const k = key(role, streamId);
    const pc = this.conns.get(k);
    this.settle(k, (p) => p.reject(new Error("closed")));
    if (!pc) return false;
    this.conns.delete(k);
    pc.close();
    return true;
  }

  private async negotiate(pc: RTCPeerConnection, role: StreamRole, streamId: string): Promise<void> {
    await pc.setLocalDescription(await pc.createOffer());
    await iceGatheringComplete(pc);
    const k = key(role, streamId);
    const answer = new Promise<string>((resolve, reject) => {
      const timer = setTimeout(() => {
        this.pending.delete(k);
        reject(new Error("the hub did not answer"));
      }, ANSWER_TIMEOUT_MS);
      this.pending.set(k, { resolve, reject, timer });
    });
    this.send({
      type: role === "publish" ? "stream_publish_offer" : "stream_view_offer",
      stream_id: streamId,
      sdp: pc.localDescription!.sdp,
    });
    const sdp = await answer;
    if (this.conns.get(k) !== pc) throw new Error("closed");
    await pc.setRemoteDescription({ type: "answer", sdp });
  }

  private settle(k: string, fn: (p: Pending) => void): void {
    const p = this.pending.get(k);
    if (!p) return;
    this.pending.delete(k);
    clearTimeout(p.timer);
    fn(p);
  }
}

function key(role: StreamRole, streamId: string): string {
  return `${role}:${streamId}`;
}

function splitKey(k: string): [StreamRole, string] {
  const i = k.indexOf(":");
  return [k.slice(0, i) as StreamRole, k.slice(i + 1)];
}
