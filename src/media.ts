/**
 * URLs of a hub's public media, for a client that renders them (an
 * `<img src>`, a download link) rather than fetching them through the session:
 * `GET /uploads/{id}`, `GET /stickers/{sha256}` and `GET /hub/landing-image`.
 * Each takes the hub's base URL, with or without a trailing slash, and encodes
 * the path segment.
 */

const base = (hubUrl: string): string => hubUrl.replace(/\/+$/, "");

/** `GET /uploads/{id}`: a file uploaded to the hub (an attachment, a banner). */
export function uploadUrl(hubUrl: string, id: string): string {
  return `${base(hubUrl)}/uploads/${encodeURIComponent(id)}`;
}

/** `GET /stickers/{sha256}`: a sticker image the hub stores. */
export function stickerUrl(hubUrl: string, sha256: string): string {
  return `${base(hubUrl)}/stickers/${encodeURIComponent(sha256)}`;
}

/** `GET /hub/landing-image`: the hub's landing banner. */
export function hubLandingImageUrl(hubUrl: string): string {
  return `${base(hubUrl)}/hub/landing-image`;
}
