// Cameras in a voice room (video-voice.md): a full mesh, one peer connection
// per participant with a camera on. Media is peer to peer; the hub only relays
// the signalling. The smaller public key makes the offer, so two cameras
// turned on at once never offer to each other.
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
  onStream: (publicKey: string, stream: MediaStream) => void;
  /** Someone's camera went off, they left, or the connection failed. */
  onGone: (publicKey: string) => void;
  /** The hub refused your camera. It is already off again, its tracks stopped. */
  onRefused?: (message: string) => void;
  /** How two participants find a path to each other. Default: Google's public STUN server. */
  iceServers?: RTCIceServer[];
  /** Default `globalThis.RTCPeerConnection`. */
  peer?: PeerCtor;
}

export class CameraMesh {
  private readonly peers = new Map<string, RTCPeerConnection>();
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
    this.enqueue(() => this.offerToAll());
  }

  /** Turns your camera off and stops its tracks. Others are still followed, for the next `enable`. */
  disable(): void {
    if (!this.local) return;
    for (const track of this.local.getTracks()) track.stop();
    this.local = null;
    try {
      this.send({ type: "video_disable", channel_id: this.channelId });
    } catch {
      // The socket is gone, and the hub turned the camera off with it.
    }
    for (const key of [...this.peers.keys()]) this.closePeer(key);
  }

  dispose(): void {
    if (this.disposed) return;
    this.disable();
    this.disposed = true;
    this.cameras.clear();
    this.unsubscribe();
  }

  /**
   * Feeds a hub message; anything that does not concern this room's cameras is
   * ignored. Only for a `send` function: an `EventStream` is listened to. Pass
   * the `voice_joined` and `error` messages too: they carry a rejoin and a refusal.
   *
   * Messages are applied one at a time, in arrival order: an ICE candidate
   * handled while its offer was still being applied would find no remote
   * description and be lost.
   */
  handle(msg: Record<string, unknown>): Promise<void> {
    const refused = msg.type === "error" && msg.context === "video_enable";
    const ours = typeof msg.type === "string" && (msg.type.startsWith("video_") || msg.type === "voice_joined") && msg.channel_id === this.channelId;
    if (!refused && !ours) return Promise.resolve();
    return this.enqueue(() => this.apply(msg));
  }

  private announce(): void {
    this.send({ type: "subscribe", channel_id: this.channelId });
    this.send({ type: "video_enable", channel_id: this.channelId });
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
        for (const key of [...this.peers.keys()]) this.closePeer(key);
        this.cameras.clear();
        if (this.local) this.announce();
        return;
      case "video_participants":
        this.cameras = new Set((msg.pubkeys as string[]).filter((key) => key !== me));
        return this.offerToAll();
      case "video_participant_enabled": {
        const key = msg.pubkey as string;
        if (key === me) return;
        this.cameras.add(key);
        return this.offer(key);
      }
      case "video_participant_disabled": {
        const key = msg.pubkey as string;
        this.cameras.delete(key);
        this.closePeer(key);
        return;
      }
    }
    if (msg.to_pubkey !== me) return;
    const from = msg.from_pubkey as string;
    if (msg.type === "video_offer_in") {
      if (!this.local) return;
      const pc = this.peers.get(from) ?? this.open(from);
      await pc.setRemoteDescription({ type: "offer", sdp: msg.sdp as string });
      const answer = await pc.createAnswer();
      await pc.setLocalDescription(answer);
      this.send({ type: "video_answer", channel_id: this.channelId, to_pubkey: from, sdp: answer.sdp ?? "" });
    } else if (msg.type === "video_answer_in") {
      await this.peers.get(from)?.setRemoteDescription({ type: "answer", sdp: msg.sdp as string });
    } else if (msg.type === "video_ice_in") {
      await this.peers.get(from)?.addIceCandidate(JSON.parse(msg.candidate as string) as RTCIceCandidateInit);
    }
  }

  private async offerToAll(): Promise<void> {
    for (const key of this.cameras) await this.offer(key);
  }

  private async offer(key: string): Promise<void> {
    if (!this.local || this.options.publicKey >= key || this.peers.has(key)) return;
    const pc = this.open(key);
    const offer = await pc.createOffer();
    await pc.setLocalDescription(offer);
    this.send({ type: "video_offer", channel_id: this.channelId, to_pubkey: key, sdp: offer.sdp ?? "" });
  }

  private open(key: string): RTCPeerConnection {
    const pc = new (this.options.peer ?? RTCPeerConnection)({ iceServers: this.options.iceServers ?? ICE_SERVERS });
    if (this.local) for (const track of this.local.getTracks()) pc.addTrack(track, this.local);
    pc.addEventListener("icecandidate", (e) => {
      if (!e.candidate || this.peers.get(key) !== pc) return;
      try {
        this.send({ type: "video_ice", channel_id: this.channelId, to_pubkey: key, candidate: JSON.stringify(e.candidate.toJSON()) });
      } catch {
        // The socket is gone: the other side drops this camera.
      }
    });
    pc.addEventListener("track", (e) => this.options.onStream(key, e.streams[0] ?? new MediaStream([e.track])));
    // "disconnected" usually recovers; closing there would tear down a working
    // call after a hiccup. Whoever really leaves is announced by the hub.
    pc.addEventListener("connectionstatechange", () => {
      if (pc.connectionState === "failed" && this.peers.get(key) === pc) this.closePeer(key);
    });
    this.peers.set(key, pc);
    return pc;
  }

  private closePeer(key: string): void {
    const pc = this.peers.get(key);
    if (!pc) return;
    this.peers.delete(key);
    pc.close();
    this.options.onGone(key);
  }
}
