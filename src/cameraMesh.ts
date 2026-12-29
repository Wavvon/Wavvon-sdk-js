// Cameras in a voice room (video-voice.md). Media is peer to peer, which shows
// each side the other's address, so a camera is only announced: nothing opens
// until someone asks to watch it. One connection per camera watched, offered by
// the side with the camera; two people watching each other hold two.
//
// Create it when you JOIN the room, not when a camera goes on: the hub sends
// the list of open cameras once, at join.
//
// Browser only: it carries the platform's MediaStream.

import { attach, type PeerCtor, type Signal, type SignalSend } from "./rtcSignal.js";

const ICE_SERVERS: RTCIceServer[] = [{ urls: "stun:stun.l.google.com:19302" }];

export interface CameraMeshOptions {
  /** The public key the hub knows you by, which for a paired device is not its own. */
  publicKey: string;
  /** Who else has a camera on now; `watch` opens one. */
  onCameras?: (publicKeys: string[]) => void;
  onStream: (publicKey: string, stream: MediaStream) => void;
  /** A camera you watched is closed: it went off, they left, or the connection failed. */
  onGone: (publicKey: string) => void;
  /** The hub refused your camera. It is already off again, its tracks stopped. */
  onRefused?: (message: string) => void;
  /** How two participants find a path to each other. Default: Google's public STUN server. */
  iceServers?: RTCIceServer[];
  /** Default `globalThis.RTCPeerConnection`. */
  peer?: PeerCtor;
}

export class CameraMesh {
  /** Cameras I watch, by who holds them. */
  private readonly incoming = new Map<string, RTCPeerConnection>();
  /** Who watches mine. */
  private readonly outgoing = new Map<string, RTCPeerConnection>();
  private readonly watched = new Set<string>();
  /** Everyone else with a camera on. */
  private cameras = new Set<string>();
  private local: MediaStream | null = null;
  private disposed = false;
  private queue: Promise<void> = Promise.resolve();
  private readonly send: SignalSend;
  private readonly unsubscribe: () => void;

  constructor(signal: Signal, readonly channelId: string, private readonly options: CameraMeshOptions) {
    [this.send, this.unsubscribe] = attach(signal, (msg) => void this.handle(msg));
  }

  get enabled(): boolean {
    return this.local !== null;
  }

  /** Turns your camera on, sending `stream`. */
  enable(stream: MediaStream): void {
    if (this.disposed) return;
    this.local = stream;
    this.announce();
  }

  /** Opens someone's camera; it arrives in `onStream`. */
  watch(publicKey: string): void {
    if (this.disposed || !this.cameras.has(publicKey) || this.watched.has(publicKey)) return;
    this.watched.add(publicKey);
    this.request(publicKey, true);
  }

  unwatch(publicKey: string): void {
    if (!this.watched.has(publicKey)) return;
    this.request(publicKey, false);
    this.drop(publicKey);
  }

  /** Turns your camera off and stops its tracks. The cameras you watch stay open. */
  disable(): void {
    if (!this.local) return;
    for (const track of this.local.getTracks()) track.stop();
    this.local = null;
    try {
      this.send({ type: "video_disable", channel_id: this.channelId });
    } catch {
      // The socket is gone, and the hub turned the camera off with it.
    }
    this.closeOutgoing();
  }

  dispose(): void {
    if (this.disposed) return;
    for (const key of [...this.watched]) this.unwatch(key);
    this.disable();
    this.disposed = true;
    this.cameras.clear();
    this.unsubscribe();
  }

  /**
   * Feeds a hub message; anything that does not concern this room's cameras is
   * ignored. Only for a `send` function: an `EventStream` is listened to. Pass
   * the `voice_joined`, `voice_participant_left` and `error` messages too: they
   * carry a rejoin, someone leaving and a refusal.
   *
   * Messages are applied one at a time, in arrival order: an ICE candidate
   * handled while its offer was still being applied would find no remote
   * description and be lost.
   */
  handle(msg: Record<string, unknown>): Promise<void> {
    const refused = msg.type === "error" && msg.context === "video_enable";
    const ours = typeof msg.type === "string" && (msg.type.startsWith("video_") || msg.type === "voice_joined" || msg.type === "voice_participant_left") && msg.channel_id === this.channelId;
    if (!refused && !ours) return Promise.resolve();
    return this.enqueue(() => this.apply(msg));
  }

  private announce(): void {
    this.send({ type: "subscribe", channel_id: this.channelId });
    this.send({ type: "video_enable", channel_id: this.channelId });
  }

  private request(key: string, watch: boolean): void {
    try {
      this.send({ type: "video_request", channel_id: this.channelId, to_pubkey: key, watch });
    } catch {
      // The socket is gone: a rejoin asks again for what is still watched.
    }
  }

  private enqueue(step: () => Promise<void>): Promise<void> {
    this.queue = this.queue.then(step).catch(() => {
      // One bad message must not stall the rest.
    });
    return this.queue;
  }

  private async apply(msg: Record<string, unknown>): Promise<void> {
    if (this.disposed) return;
    const me = this.options.publicKey;
    switch (msg.type) {
      case "error":
        if (!this.local) return;
        this.disable();
        this.options.onRefused?.(String(msg.message ?? "refused"));
        return;
      case "voice_joined":
        // Joined again after the socket dropped: the hub turned our camera off
        // with it, and lists the cameras that are on right after this.
        this.closeOutgoing();
        for (const key of [...this.incoming.keys()]) this.closeIncoming(key);
        this.setCameras([]);
        if (this.local) this.announce();
        return;
      case "video_participants":
        this.setCameras((msg.pubkeys as string[]).filter((key) => key !== me));
        for (const key of [...this.watched]) {
          if (!this.cameras.has(key)) this.drop(key);
          else if (!this.incoming.has(key)) this.request(key, true);
        }
        return;
      case "video_participant_enabled": {
        const key = msg.pubkey as string;
        if (key === me) return;
        this.setCameras([...this.cameras, key]);
        return;
      }
      case "video_participant_disabled": {
        const key = msg.pubkey as string;
        this.setCameras([...this.cameras].filter((other) => other !== key));
        this.drop(key);
        return;
      }
      case "voice_participant_left":
        this.close(this.outgoing, msg.public_key as string);
        return;
    }
    if (msg.to_pubkey !== me) return;
    const from = msg.from_pubkey as string;
    if (msg.type === "video_request_in") {
      this.close(this.outgoing, from);
      if (!msg.watch || !this.local) return;
      const pc = this.open(from, this.outgoing);
      for (const track of this.local.getTracks()) pc.addTrack(track, this.local);
      const offer = await pc.createOffer();
      await pc.setLocalDescription(offer);
      this.send({ type: "video_offer", channel_id: this.channelId, to_pubkey: from, sdp: offer.sdp ?? "" });
    } else if (msg.type === "video_offer_in") {
      if (!this.watched.has(from)) return;
      this.close(this.incoming, from);
      const pc = this.open(from, this.incoming);
      await pc.setRemoteDescription({ type: "offer", sdp: msg.sdp as string });
      const answer = await pc.createAnswer();
      await pc.setLocalDescription(answer);
      this.send({ type: "video_answer", channel_id: this.channelId, to_pubkey: from, sdp: answer.sdp ?? "" });
    } else if (msg.type === "video_answer_in") {
      await this.outgoing.get(from)?.setRemoteDescription({ type: "answer", sdp: msg.sdp as string });
    } else if (msg.type === "video_ice_in") {
      const { camera, ...candidate } = JSON.parse(msg.candidate as string) as RTCIceCandidateInit & { camera: boolean };
      await (camera ? this.incoming : this.outgoing).get(from)?.addIceCandidate(candidate);
    }
  }

  private setCameras(keys: string[]): void {
    this.cameras = new Set(keys);
    this.options.onCameras?.([...this.cameras]);
  }

  private open(key: string, side: Map<string, RTCPeerConnection>): RTCPeerConnection {
    const pc = new (this.options.peer ?? RTCPeerConnection)({ iceServers: this.options.iceServers ?? ICE_SERVERS });
    pc.addEventListener("icecandidate", (e) => {
      if (!e.candidate || side.get(key) !== pc) return;
      try {
        // `camera` says which of the two connections it is for, when each watches the other.
        const candidate = JSON.stringify({ ...e.candidate.toJSON(), camera: side === this.outgoing });
        this.send({ type: "video_ice", channel_id: this.channelId, to_pubkey: key, candidate });
      } catch {
        // The socket is gone: the other side drops this camera.
      }
    });
    if (side === this.incoming) pc.addEventListener("track", (e) => this.options.onStream(key, e.streams[0] ?? new MediaStream([e.track])));
    // "disconnected" usually recovers; closing there would tear down a working
    // call after a hiccup. Whoever really leaves is announced by the hub.
    pc.addEventListener("connectionstatechange", () => {
      if (pc.connectionState !== "failed" || side.get(key) !== pc) return;
      if (side === this.incoming) this.unwatch(key);
      else this.close(side, key);
    });
    side.set(key, pc);
    return pc;
  }

  private close(side: Map<string, RTCPeerConnection>, key: string): boolean {
    const pc = side.get(key);
    if (!pc) return false;
    side.delete(key);
    pc.close();
    return true;
  }

  private closeOutgoing(): void {
    for (const key of [...this.outgoing.keys()]) this.close(this.outgoing, key);
  }

  private closeIncoming(key: string): void {
    if (this.close(this.incoming, key)) this.options.onGone(key);
  }

  private drop(key: string): void {
    const watched = this.watched.delete(key);
    if (this.close(this.incoming, key) || watched) this.options.onGone(key);
  }
}
