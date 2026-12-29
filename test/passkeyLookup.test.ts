import { describe, expect, it } from "vitest";
import { getPasskeyLookup, startPasskeyLookup } from "../src/index.js";

describe("passkey lookup (identity-recovery-flow.md §1)", () => {
  it("starts with no session and reads what the page found", async () => {
    const calls: { url: string; method: string; auth: string | null }[] = [];
    const fetchImpl = (async (url: string, init: RequestInit = {}) => {
      calls.push({ url, method: init.method ?? "GET", auth: new Headers(init.headers).get("authorization") });
      if (url.endsWith("/recovery/passkey/lookups")) {
        return Response.json({ lookup_id: "tok", page_url: "https://hub.test/recovery/passkey?lookup=tok", rp_id: "hub.test", expires_at: 9 });
      }
      return Response.json({ rp_id: "hub.test", challenge: "AA", expires_at: 9, identity_ids: ["a1".repeat(32)] });
    }) as typeof fetch;
    const start = await startPasskeyLookup("https://hub.test", { fetch: fetchImpl });
    expect(start.page_url).toContain("?lookup=tok");
    const found = await getPasskeyLookup("https://hub.test", start.lookup_id, { fetch: fetchImpl });
    expect(found.identity_ids).toEqual(["a1".repeat(32)]);
    expect(calls).toEqual([
      { url: "https://hub.test/recovery/passkey/lookups", method: "POST", auth: null },
      { url: "https://hub.test/recovery/passkey/lookups/tok", method: "GET", auth: null },
    ]);
  });
});
