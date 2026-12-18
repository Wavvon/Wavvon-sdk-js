import { expect, it } from "vitest";
import { HubError, HubUnavailableError, hubInfo, publicClient } from "../src/index.js";

const json = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });

it("reads a typed route without logging in", async () => {
  const seen: Request[] = [];
  const hub = publicClient("https://hub.example/", { fetch: async (r) => { seen.push(r as Request); return json({ hub_name: "Serra" }); } });
  const { data } = await hub.GET("/join/{code}", { params: { path: { code: "a/b" } } });
  expect(data?.hub_name).toBe("Serra");
  expect(seen.map((r) => r.url)).toEqual(["https://hub.example/join/a%2Fb"]);
  expect(seen[0]?.headers.has("Authorization")).toBe(false);
});

it("retries a read, and never a write that may have happened", async () => {
  let calls = 0;
  const hub = publicClient("https://hub.example", { retry: { baseDelayMs: 0 }, fetch: async () => (++calls === 1 ? json({}, 503) : json({ status: "ok" })) });
  expect((await hub.GET("/health")).response.status).toBe(200);
  expect(calls).toBe(2);
  calls = 0;
  await expect(hub.POST("/challenge/verify", { body: {} as never })).rejects.toThrow(HubUnavailableError);
  expect(calls).toBe(1);
});

it("hubInfo answers the info or throws what the hub said", async () => {
  expect((await hubInfo("https://hub.example/", { fetch: async () => json({ name: "Serra" }) })).name).toBe("Serra");
  await expect(hubInfo("https://hub.example", { fetch: async () => json("no", 404) })).rejects.toThrow(HubError);
});
