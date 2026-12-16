// The voice transport (voice-transport-v3.md): one WebRTC data channel,
// negotiated on stream 0, unordered, no retransmission. The hub is ICE-lite
// and answers with its host candidates, so no STUN or TURN server is
// configured. The room sees only send, onMessage, onClose and close.
//
// Two implementations: `werift` for Node (voiceTransportWerift.ts, loaded on
// join) and the platform's own RTCPeerConnection for a browser
// (voiceTransportBrowser.ts); voiceTransportSelect.ts picks one.

export { MAX_PACKET } from "./voiceSealer.js";
export const OPEN_TIMEOUT_MS = 10_000;

export interface Link {
  send(packet: Uint8Array): void;
  close(): void;
}

export interface LinkHandlers {
  onMessage(packet: Uint8Array): void;
  onClose(): void;
}

export interface PendingOffer {
  sdp: string;
  /**
   * The platform data channel, still connecting: the one moment a browser
   * lets it be transferred to a Worker (an open channel is not transferable).
   * Absent on a transport without one.
   */
  readonly channel?: unknown;
  /**
   * `detached`: the channel now belongs to someone else. Only the peer is
   * negotiated and watched; the returned link sends nothing and does not wait
   * for the channel to open.
   */
  accept(answerSdp: string, handlers: LinkHandlers, opts?: { detached?: boolean }): Promise<Link>;
  close(): void;
}

/** Builds the WebRTC offer for one audio session. Implement it to bring another WebRTC stack. */
export interface VoiceTransport {
  createOffer(): Promise<PendingOffer>;
}

/**
 * Which WebRTC stack carries the audio: `"browser"` (globalThis.RTCPeerConnection),
 * `"werift"` (Node, the optional peer package), `"auto"` (the default: the
 * browser one when RTCPeerConnection exists, werift otherwise) or your own.
 */
export type VoiceTransportOption = "auto" | "browser" | "werift" | VoiceTransport;
