// The Node voice transport, over werift (an optional peer dependency). The
// only module here that may use Buffer: werift's send wants one.

import { VoiceError } from "./errors.js";
import { OPEN_TIMEOUT_MS, type PendingOffer, type VoiceTransport } from "./voiceTransport.js";

type Werift = typeof import("werift");

// A variable specifier: a bundler never sees "werift" and so never pulls it
// into a browser build, and Node resolves it only when a Node room is joined.
const WERIFT = "werift";

async function loadWerift(): Promise<Werift> {
  try {
    return (await import(/* @vite-ignore */ WERIFT)) as Werift;
  } catch (e) {
    throw new VoiceError("transport", `voice needs the optional "werift" package (npm i werift): ${String(e)}`);
  }
}

async function createOffer(): Promise<PendingOffer> {
  const { RTCPeerConnection } = await loadWerift();
  const pc = new RTCPeerConnection({ iceServers: [] });
  const dc = pc.createDataChannel("voice", { negotiated: true, id: 0, ordered: false, maxRetransmits: 0 });
  const close = () => {
    void pc.close().catch(() => {});
  };
  try {
    await pc.setLocalDescription(await pc.createOffer());
    // The hub takes no trickled candidates: the offer must carry them all.
    if (pc.iceGatheringState !== "complete") {
      await new Promise<void>((resolve) => {
        const { unSubscribe } = pc.iceGatheringStateChange.subscribe((s) => {
          if (s === "complete") {
            unSubscribe();
            resolve();
          }
        });
      });
    }
  } catch (e) {
    close();
    throw new VoiceError("transport", `could not build the WebRTC offer: ${String(e)}`);
  }
  const sdp = pc.localDescription?.sdp;
  if (!sdp) {
    close();
    throw new VoiceError("transport", "WebRTC produced no offer");
  }
  return {
    sdp,
    close,
    async accept(answerSdp, handlers) {
      let closed = false;
      const ended = () => {
        if (closed) return;
        closed = true;
        handlers.onClose();
      };
      dc.onMessage.subscribe((data) => {
        if (typeof data !== "string") handlers.onMessage(new Uint8Array(data));
      });
      dc.stateChanged.subscribe((s) => {
        if (s === "closed") ended();
      });
      pc.connectionStateChange.subscribe((s) => {
        if (s === "failed" || s === "closed") ended();
      });
      try {
        await pc.setRemoteDescription({ type: "answer", sdp: answerSdp });
        if (dc.readyState !== "open") {
          await new Promise<void>((resolve, reject) => {
            const timer = setTimeout(() => reject(new Error("timed out")), OPEN_TIMEOUT_MS);
            dc.stateChanged.subscribe((s) => {
              if (s === "open") {
                clearTimeout(timer);
                resolve();
              }
            });
          });
        }
      } catch (e) {
        closed = true;
        close();
        throw new VoiceError("transport", `voice data channel did not open: ${String(e)}`);
      }
      return {
        send(packet) {
          if (dc.readyState === "open") dc.send(Buffer.from(packet.buffer, packet.byteOffset, packet.byteLength));
        },
        close() {
          closed = true;
          close();
        },
      };
    },
  };
}

export const weriftTransport: VoiceTransport = { createOffer };
