import { describe, expect, it } from "vitest";
import { HubUnavailableError, ReplayUnavailableError, UnsupportedByHubError, WavvonClient } from "../src/index.js";

const seed = "02".repeat(32);

/** A hub with a token that can be revoked mid-run and a flaky /channels. */
function fakeHub(capabilities: string[]) {
  let tokens = 0;
  let valid = "";
  let flaky = 0;
  let ticketStatus = 0;
  const log: string[] = [];
  const bodies: Record<string, unknown> = {};
  const fetchImpl = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const req = input instanceof Request ? input : new Request(String(input), init);
    const path = new URL(req.url).pathname;
    log.push(`${req.method} ${path}`);
    if (path === "/info") return Response.json({ public_key: "aa", capabilities });
    if (path === "/auth/challenge") return Response.json({ challenge: "00".repeat(32), scheme: "tagged-v1" });
    if (path === "/auth/verify") {
      valid = `t${++tokens}`;
      return Response.json({ token: valid, scope: "member", canonical_pubkey: "me" });
    }
    if (req.headers.get("authorization") !== `Bearer ${valid}`) return new Response("expired", { status: 401 });
    if (path === "/ws/ticket" && ticketStatus) return new Response("down", { status: ticketStatus });
    if (path === "/ws/ticket") return Response.json({ ticket: "k 1", expires_in: 30 });
    if (path === "/channels" && flaky-- > 0) return new Response(null, { status: 429 });
    if (path === "/me/app/commands") return new Response(null, { status: 200 });
    if (path === "/me/app/profile") {
      bodies[path] = await req.json();
      return new Response(null, { status: 200 });
    }
    if (path === "/me/app") {
      if (!bodies["/me/app/profile"]) return new Response("no app", { status: 404 });
      return Response.json({ pubkey: "me", name: "Echo", commands: [], needs: [{ permission: "messages.send", held: false }] });
    }
    if (path === "/me/events") {
      const cursor = new URL(req.url).searchParams.get("cursor");
      log.push(`cursor=${cursor}`);
      if (cursor === "1") return Response.json({ type: "replay_unavailable", earliest_seq: 40, earliest_at: 9 }, { status: 410 });
      return Response.json([{ type: "hub_event", seq: 42, event: "member.joined", hub_url: "http://hub", at: 1, payload: {}, replayed: true }]);
    }
    return Response.json([{ id: "c1", name: "general" }]);
  }) as typeof fetch;
  return {
    fetchImpl,
    log,
    bodies,
    revoke: () => (valid = "revoked"),
    flake: (n: number) => (flaky = n),
    failTickets: (status: number) => (ticketStatus = status),
  };
}

const fast = { baseDelayMs: 1, maxDelayMs: 1 };

describe("WavvonClient", () => {
  it("gives the socket URL with a ticket where the hub offers one, else the token", async () => {
    const ticketed = new WavvonClient({ hubUrl: "http://hub", seed, fetch: fakeHub(["ws.ticket"]).fetchImpl, retry: fast });
    expect(await ticketed.socketUrl()).toBe("ws://hub/ws?ticket=k%201");
    const older = new WavvonClient({ hubUrl: "http://hub", seed, fetch: fakeHub([]).fetchImpl, retry: fast });
    expect(await older.socketUrl()).toBe("ws://hub/ws?token=t1");
  });

  it("never falls back to the token when a hub that offers tickets fails the ticket request", async () => {
    for (const status of [503, 404]) {
      const hub = fakeHub(["ws.ticket"]);
      hub.failTickets(status);
      const client = new WavvonClient({ hubUrl: "http://hub", seed, fetch: hub.fetchImpl, retry: fast });
      await expect(client.socketUrl()).rejects.toThrow();
      hub.failTickets(0);
      expect(await client.socketUrl()).toBe("ws://hub/ws?ticket=k%201");
    }
  });

  it("adds the bearer, re-authenticates once on 401 and retries the call", async () => {
    const hub = fakeHub([]);
    const client = new WavvonClient({ hubUrl: "http://hub", seed, fetch: hub.fetchImpl, retry: fast });
    const states: string[] = [];
    client.onStateChange((s) => states.push(s));
    expect((await client.rest.GET("/channels")).data).toHaveLength(1);
    hub.revoke();
    expect((await client.rest.GET("/channels")).response.status).toBe(200);
    expect(hub.log.filter((l) => l === "POST /auth/verify")).toHaveLength(2);
    expect(states).toEqual(["authenticating", "ready", "authenticating", "ready"]);
  });

  it("does not repeat a refused login on every request, but login() tries at once", async () => {
    const hub = fakeHub([]);
    let banned = false;
    let verifies = 0;
    const fetchImpl = (async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = input instanceof Request ? input.url : String(input);
      if (url.endsWith("/auth/verify")) {
        verifies++;
        if (banned) return new Response("banned", { status: 403 });
      }
      return hub.fetchImpl(input, init);
    }) as typeof fetch;
    // Node 20 has no global WebSocket, and a refused login must not get as far as opening one.
    const NoSocket = class {
      constructor() {
        throw new Error("opened a socket");
      }
    } as never;
    const client = new WavvonClient({ hubUrl: "http://hub", seed, fetch: fetchImpl, retry: fast, WebSocket: NoSocket });
    await client.login();
    hub.revoke();
    banned = true;
    for (let i = 0; i < 5; i++) await expect(client.rest.GET("/channels")).rejects.toMatchObject({ status: 403 });
    expect(verifies).toBe(2);
    const stream = client.connect();
    await new Promise<void>((resolve) => stream.onStateChange((s) => s === "closed" && resolve()));
    expect(stream.endedBy?.status).toBe(403);
    expect(verifies).toBe(2);
    await expect(client.login()).rejects.toMatchObject({ status: 403 });
    expect(verifies).toBe(3);
    banned = false;
    await client.login();
    expect((await client.rest.GET("/channels")).data).toHaveLength(1);
  });

  it("retries 429 and fails loudly once the budget is spent", async () => {
    const hub = fakeHub([]);
    const client = new WavvonClient({ hubUrl: "http://hub", seed, fetch: hub.fetchImpl, retry: { ...fast, maxAttempts: 3 } });
    hub.flake(2);
    expect((await client.rest.GET("/channels")).response.status).toBe(200);
    hub.flake(10);
    await expect(client.rest.GET("/channels")).rejects.toBeInstanceOf(HubUnavailableError);
  });

  it("sends a write once when the hub answers 502", async () => {
    const hub = fakeHub([]);
    let posts = 0;
    const fetchImpl = (async (input: RequestInfo | URL, init?: RequestInit) => {
      const req = input instanceof Request ? input : new Request(String(input), init);
      if (req.method === "POST" && new URL(req.url).pathname.endsWith("/messages")) {
        posts++;
        return new Response(null, { status: 502 });
      }
      return hub.fetchImpl(input, init);
    }) as typeof fetch;
    const client = new WavvonClient({ hubUrl: "http://hub", seed, fetch: fetchImpl, retry: fast });
    await expect(
      client.rest.POST("/channels/{channel_id}/messages", { params: { path: { channel_id: "c1" } }, body: { content: "hi" } } as never),
    ).rejects.toBeInstanceOf(HubUnavailableError);
    expect(posts).toBe(1);
  });

  it("gates app registration on the apps.register capability", async () => {
    const without = new WavvonClient({ hubUrl: "http://hub", seed, fetch: fakeHub([]).fetchImpl });
    await expect(without.setAppCommands([])).rejects.toBeInstanceOf(UnsupportedByHubError);
    const hub = fakeHub(["apps.register"]);
    const withCap = new WavvonClient({ hubUrl: "http://hub", seed, fetch: hub.fetchImpl });
    await withCap.setAppCommands([{ name: "echo", description: "Echo" }]);
    expect(hub.log).toContain("PUT /me/app/commands");
  });

  it("declares needs only to a hub that advertises apps.needs", async () => {
    const needs = [{ permission: "messages.send" }, { permission: "messages.manage", channel_id: "c1" }];
    const hub = fakeHub(["apps.register", "apps.needs"]);
    const client = new WavvonClient({ hubUrl: "http://hub", seed, fetch: hub.fetchImpl });
    expect(await client.getAppRegistration()).toBeUndefined();
    await client.setAppProfile({ name: "Echo", needs });
    expect(hub.bodies["/me/app/profile"]).toEqual({ name: "Echo", needs });
    expect((await client.getAppRegistration())?.needs).toEqual([{ permission: "messages.send", held: false }]);

    const old = fakeHub(["apps.register"]);
    const oldClient = new WavvonClient({ hubUrl: "http://hub", seed, fetch: old.fetchImpl });
    await oldClient.setAppProfile({ name: "Echo", needs });
    expect(old.bodies["/me/app/profile"]).toEqual({ name: "Echo" });
  });

  it("polls hub_event envelopes after a cursor and reports a cursor outside the window", async () => {
    const hub = fakeHub([]);
    const client = new WavvonClient({ hubUrl: "http://hub", seed, fetch: hub.fetchImpl });
    const events = await client.pollEvents(41);
    expect(events.map((e) => e.seq)).toEqual([42]);
    expect(hub.log).toContain("cursor=41");
    const gone = await client.pollEvents(1).catch((e: unknown) => e);
    expect(gone).toBeInstanceOf(ReplayUnavailableError);
    expect((gone as ReplayUnavailableError).earliestSeq).toBe(40);
  });

  it("gives a file the time it needs, and holds any other call to the timeout", async () => {
    const hub = fakeHub([]);
    const slow = (async (input: RequestInfo | URL, init?: RequestInit) => {
      const req = input instanceof Request ? input : new Request(String(input), init);
      if (req.method !== "POST" || req.url.includes("/auth/")) return hub.fetchImpl(req);
      await new Promise((r) => setTimeout(r, 80));
      if (req.signal.aborted) throw req.signal.reason;
      return new Response(req.headers.get("content-type"));
    }) as typeof fetch;
    const client = new WavvonClient({ hubUrl: "http://hub", seed, fetch: slow, retry: { ...fast, timeoutMs: 20 } });
    const form = new FormData();
    form.append("file", new Blob(["PIXELS"]), "a.png");
    const sent = await client.rest.POST("/channels/{channel_id}/upload" as never, { body: form, bodySerializer: (b: unknown) => b, parseAs: "text" } as never);
    expect(String((sent as { data: unknown }).data)).toContain("multipart/form-data");
    await expect(client.rest.POST("/channels" as never, { body: {} } as never)).rejects.toBeInstanceOf(HubUnavailableError);
  });
});
