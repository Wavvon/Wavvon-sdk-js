import type { EventStream } from "./events.js";

export type PeerCtor = new (config?: RTCConfiguration) => RTCPeerConnection;

/** Sends one frame on the hub's main socket. */
export type SignalSend = (msg: { type: string; [key: string]: unknown }) => void;

/**
 * Where signalling travels: the client's `EventStream`, or a `send` function
 * for a program that owns its socket and feeds the hub's messages to `handle`.
 */
export type Signal = EventStream | SignalSend;

export function attach(signal: Signal, handle: (msg: Record<string, unknown>) => void): [SignalSend, () => void] {
  if (typeof signal === "function") return [signal, () => {}];
  return [(msg) => signal.sendRaw(msg), signal.on("*", (ev) => handle(ev as unknown as Record<string, unknown>))];
}

/** The hub takes no trickled candidates: an offer to it must carry them all. */
export function iceGatheringComplete(pc: RTCPeerConnection): Promise<void> {
  if (pc.iceGatheringState === "complete") return Promise.resolve();
  return new Promise((resolve) => {
    const done = () => {
      if (pc.iceGatheringState !== "complete") return;
      pc.removeEventListener("icegatheringstatechange", done);
      resolve();
    };
    pc.addEventListener("icegatheringstatechange", done);
  });
}
