import { HubError, HubUnavailableError } from "./errors.js";
import { fetchWithRetry, type RetryOptions } from "./retry.js";

/** A hub by URL, or a `WavvonClient` (only its `hubUrl` is used). */
export type HubTarget = string | { readonly hubUrl: string };

export interface HubCallOptions {
  fetch?: typeof fetch;
  retry?: RetryOptions;
}

export const hubUrlOf = (target: HubTarget): string => (typeof target === "string" ? target : target.hubUrl).replace(/\/+$/, "");

/**
 * An unauthenticated call: the identity endpoints are self-authenticating (the
 * envelope carries its own signature, a pairing token gates the rest), so the
 * new device in a pairing, which has no session yet, can use them. A 429, 5xx
 * or network failure is retried and, when it runs out, thrown as
 * `HubUnavailableError`; any other non-2xx throws `HubError`, except the
 * statuses in `allow`, which come back as they are.
 */
export async function hubCall(
  target: HubTarget,
  path: string,
  init: { method?: string; body?: unknown; allow?: number[] } = {},
  opts: HubCallOptions = {},
): Promise<Response> {
  const method = init.method ?? "GET";
  const doFetch = opts.fetch ?? fetch;
  const body = init.body === undefined ? undefined : JSON.stringify(init.body);
  const res = await fetchWithRetry(
    (signal) =>
      doFetch(`${hubUrlOf(target)}${path}`, {
        method,
        body,
        headers: body === undefined ? undefined : { "Content-Type": "application/json" },
        signal,
      }),
    opts.retry,
    {},
    { idempotent: method === "GET" || method === "PUT" },
  );
  if (!res.ok && !init.allow?.includes(res.status)) throw new HubError(res.status, await res.text(), res.headers);
  return res;
}

/**
 * The hub's clock, unix seconds, from `GET /info`: what to sign with wherever
 * the hub compares the signed time with its own, as this device's clock may be
 * off. A hub too old to say it leaves only the device's clock.
 */
export async function hubNow(target: HubTarget, opts?: HubCallOptions): Promise<number> {
  return nowFrom((await (await hubCall(target, "/info", {}, opts)).json()) as { now?: number });
}

/** The hub's clock in an `/info` answer just read. */
export const nowFrom = (info: { now?: number }): number => info.now ?? Math.floor(Date.now() / 1000);

/**
 * How long a read that merges what every hub says still waits for the others
 * once one hub has answered. Several home hubs exist so that one that is down
 * holds nothing up.
 */
export const SLOW_HUB_GRACE_MS = 3000;

/** One hub's answer to {@link fromEveryHub}. */
export type HubAnswer<T> = { hubUrl: string; ok: true; value: T } | { hubUrl: string; ok: false; error: unknown };

/**
 * Runs `read` against every hub at once and returns each hub's answer, in the
 * hubs' order. Once one hub has answered, the others get
 * {@link SLOW_HUB_GRACE_MS} more; a hub still silent then is a
 * `HubUnavailableError`.
 */
export function fromEveryHub<T, H extends HubTarget = HubTarget>(hubs: readonly H[], read: (hub: H) => Promise<T>): Promise<HubAnswer<T>[]> {
  return everyHub(hubs, read, SLOW_HUB_GRACE_MS);
}

/**
 * The same for a write to every hub, once one hub has taken it: longer, as a
 * write that is cut short is not made on that hub.
 */
export const SLOW_HUB_WRITE_GRACE_MS = 10_000;

/** `fromEveryHub` with the grace given. */
export async function everyHub<T, H extends HubTarget = HubTarget>(hubs: readonly H[], read: (hub: H) => Promise<T>, graceMs: number): Promise<HubAnswer<T>[]> {
  const out: (HubAnswer<T> | undefined)[] = hubs.map(() => undefined);
  let timer: ReturnType<typeof setTimeout> | undefined;
  let graceOver!: () => void;
  const grace = new Promise<void>((resolve) => (graceOver = resolve));
  const all = Promise.all(
    hubs.map(async (hub, i) => {
      const hubUrl = hubUrlOf(hub);
      try {
        const value = await read(hub);
        out[i] = { hubUrl, ok: true, value };
        timer ??= setTimeout(graceOver, graceMs);
      } catch (error) {
        out[i] = { hubUrl, ok: false, error };
      }
    }),
  );
  await Promise.race([all, grace]);
  if (timer !== undefined) clearTimeout(timer);
  return hubs.map((hub, i) => out[i] ?? { hubUrl: hubUrlOf(hub), ok: false, error: new HubUnavailableError("no answer while the other hubs had answered") });
}
