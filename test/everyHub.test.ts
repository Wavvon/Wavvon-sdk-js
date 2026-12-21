import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { HubUnavailableError } from "../src/errors.js";
import { fromEveryHub, SLOW_HUB_GRACE_MS, SLOW_HUB_WRITE_GRACE_MS } from "../src/hubHttp.js";
import { toEveryHub } from "../src/devices.js";

const hubs = ["https://a", "https://down", "https://c"];

describe("every hub at once", () => {
  beforeEach(() => vi.useFakeTimers());
  afterEach(() => vi.useRealTimers());

  it("a hub that never answers holds a read only for the grace", async () => {
    let done = false;
    const read = fromEveryHub(hubs, (hub) => {
      if (hub === "https://down") return new Promise<number>(() => {});
      if (hub === "https://c") return Promise.reject(new Error("refused"));
      return Promise.resolve(1);
    }).then((r) => {
      done = true;
      return r;
    });
    await vi.advanceTimersByTimeAsync(SLOW_HUB_GRACE_MS - 1);
    expect(done).toBe(false);
    await vi.advanceTimersByTimeAsync(1);
    const answers = await read;
    expect(answers.map((a) => a.hubUrl)).toEqual(hubs);
    expect(answers[0]).toMatchObject({ ok: true, value: 1 });
    expect(answers[1]).toMatchObject({ ok: false });
    expect(answers[1]?.ok === false && answers[1].error).toBeInstanceOf(HubUnavailableError);
    expect(answers[2]).toMatchObject({ ok: false });
  });

  it("a read where every hub fails returns at once", async () => {
    const answers = await fromEveryHub(hubs, () => Promise.reject(new Error("down")));
    expect(answers.every((a) => !a.ok)).toBe(true);
  });

  it("a write to every hub takes the slowest, not the sum", async () => {
    const write = toEveryHub(hubs, (hub) => new Promise((resolve, reject) => setTimeout(() => (hub === "https://down" ? reject(new Error("down")) : resolve(null)), 400)));
    await vi.advanceTimersByTimeAsync(400);
    const out = await write;
    expect(out.accepted).toEqual(["https://a", "https://c"]);
    expect(out.failed.map((f) => f.hubUrl)).toEqual(["https://down"]);
  });

  it("a hub that never takes a write holds it only for the write grace", async () => {
    let done = false;
    const write = toEveryHub(hubs, (hub) => (hub === "https://down" ? new Promise(() => {}) : Promise.resolve())).then((r) => {
      done = true;
      return r;
    });
    await vi.advanceTimersByTimeAsync(SLOW_HUB_WRITE_GRACE_MS - 1);
    expect(done).toBe(false);
    await vi.advanceTimersByTimeAsync(1);
    const out = await write;
    expect(out.accepted).toEqual(["https://a", "https://c"]);
    expect(out.failed[0]?.hubUrl).toBe("https://down");
    expect(out.failed[0]?.error).toBeInstanceOf(HubUnavailableError);
  });
});
