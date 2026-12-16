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
  accept(answerSdp: string, handlers: LinkHandlers): Promise<Link>;
  close(): void;
}

/** Builds the WebRTC offer for one audio session. Implement it to bring another WebRTC stack. */
export interface VoiceTransport {
  /**
   * `onChannel` is called synchronously with the platform data channel right
   * after it is created: a browser lets it be transferred to a Worker only
   * then, not after any await and not once it is open. If it returns true the
   * channel is the caller's: the link neither sends on it nor listens to it
   * nor waits for it to open. A transport without such a channel never calls it.
   */
  createOffer(opts?: { onChannel?: (channel: unknown) => boolean }): Promise<PendingOffer>;
}

/**
 * Which WebRTC stack carries the audio: `"browser"` (globalThis.RTCPeerConnection),
 * `"werift"` (Node, the optional peer package), `"auto"` (the default: the
 * browser one when RTCPeerConnection exists, werift otherwise) or your own.
 */
export type VoiceTransportOption = "auto" | "browser" | "werift" | VoiceTransport;
