import { describe, expect, it } from "vitest";
import { hubLandingImageUrl, stickerUrl, uploadUrl } from "../src/index.js";

describe("media URLs", () => {
  it("join the hub's base and encode their segment", () => {
    expect(uploadUrl("https://h.example/", "a/b c")).toBe("https://h.example/uploads/a%2Fb%20c");
    expect(stickerUrl("https://h.example", "ab12")).toBe("https://h.example/stickers/ab12");
    expect(hubLandingImageUrl("https://h.example//")).toBe("https://h.example/hub/landing-image");
  });
});
