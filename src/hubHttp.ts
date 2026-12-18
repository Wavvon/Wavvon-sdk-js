import { HubError } from "./errors.js";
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
  if (!res.ok && !init.allow?.includes(res.status)) throw new HubError(res.status, await res.text());
  return res;
}
