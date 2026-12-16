// The browser voice transport: the platform's RTCPeerConnection, no
// dependency. The peer and its one data channel (negotiated id 0, unordered,
// no retransmission) are the same as the Node transport's.

import { VoiceError } from "./errors.js";
import { OPEN_TIMEOUT_MS, type PendingOffer, type VoiceTransport } from "./voiceTransport.js";

type PeerCtor = new (config?: RTCConfiguration) => RTCPeerConnection;

function iceGatheringComplete(pc: RTCPeerConnection): Promise<void> {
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

/** `ctor` defaults to `globalThis.RTCPeerConnection`; pass one to bring a polyfill or a fake. */
export function browserTransport(ctor?: PeerCtor): VoiceTransport {
  return {
    async createOffer(offerOpts): Promise<PendingOffer> {
      const Peer = ctor ?? (globalThis as { RTCPeerConnection?: PeerCtor }).RTCPeerConnection;
      if (!Peer) throw new VoiceError("transport", "no RTCPeerConnection here; use the werift transport on Node");
      const pc = new Peer({ iceServers: [] });
      const dc = pc.createDataChannel("voice", { negotiated: true, id: 0, ordered: false, maxRetransmits: 0 });
      let detached = false;
      if (offerOpts?.onChannel) {
        try {
          detached = offerOpts.onChannel(dc) === true;
        } catch {
          detached = false;
        }
      }
      if (!detached) dc.binaryType = "arraybuffer";
      const close = () => {
        try {
          dc.close();
        } catch {
          /* already closed, or transferred away */
        }
        try {
          pc.close();
        } catch {
          /* already closed */
        }
      };
      try {
        await pc.setLocalDescription(await pc.createOffer());
        // The hub takes no trickled candidates: the offer must carry them all.
        await iceGatheringComplete(pc);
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
          if (!detached) {
            dc.addEventListener("message", (ev) => {
              const data = (ev as MessageEvent).data as unknown;
              if (data instanceof ArrayBuffer) handlers.onMessage(new Uint8Array(data));
              else if (ArrayBuffer.isView(data)) handlers.onMessage(new Uint8Array(data.buffer, data.byteOffset, data.byteLength));
            });
            dc.addEventListener("close", ended);
          }
          pc.addEventListener("connectionstatechange", () => {
            if (pc.connectionState === "failed" || pc.connectionState === "closed") ended();
          });
          try {
            await pc.setRemoteDescription({ type: "answer", sdp: answerSdp });
            if (!detached && dc.readyState !== "open") {
              await new Promise<void>((resolve, reject) => {
                const timer = setTimeout(() => reject(new Error("timed out")), OPEN_TIMEOUT_MS);
                dc.addEventListener(
                  "open",
                  () => {
                    clearTimeout(timer);
                    resolve();
                  },
                  { once: true },
                );
                dc.addEventListener(
                  "close",
                  () => {
                    clearTimeout(timer);
                    reject(new Error("closed before opening"));
                  },
                  { once: true },
                );
              });
            }
          } catch (e) {
            closed = true;
            close();
            throw new VoiceError("transport", `voice data channel did not open: ${String(e)}`);
          }
          return {
            send(packet) {
              if (!detached && dc.readyState === "open") dc.send(packet as Uint8Array<ArrayBuffer>);
            },
            close() {
              closed = true;
              close();
            },
          };
        },
      };
    },
  };
}
