import { VoiceError } from "./errors.js";
import type { VoiceTransport, VoiceTransportOption } from "./voiceTransport.js";
import { browserTransport } from "./voiceTransportBrowser.js";
import { weriftTransport } from "./voiceTransportWerift.js";

export function resolveTransport(option: VoiceTransportOption = "auto"): VoiceTransport {
  if (typeof option === "object") return option;
  if (option === "browser") return browserTransport();
  if (option === "werift") return weriftTransport;
  if (option !== "auto") throw new VoiceError("transport", `unknown voice transport "${String(option)}"`);
  return typeof (globalThis as { RTCPeerConnection?: unknown }).RTCPeerConnection === "function"
    ? browserTransport()
    : weriftTransport;
}
