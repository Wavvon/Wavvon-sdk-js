import createClient, { type Client } from "openapi-fetch";
import type { HubInfo } from "./client.js";
import type { paths } from "./generated/schema.js";
import { hubCall, hubUrlOf, type HubCallOptions, type HubTarget } from "./hubHttp.js";
import { fetchWithRetry, IDEMPOTENT_METHODS } from "./retry.js";

/**
 * A hub's REST routes with no session: what anyone may read (`/info`,
 * `/join/{code}`, `/certs/types`, `/hub/languages`) and the admission challenge
 * of a hub not joined yet. It never logs in, so a route that needs a member
 * answers 401. A 429, 5xx or network failure is retried like everywhere else.
 */
export function publicClient(hub: HubTarget, opts: HubCallOptions = {}): Client<paths> {
  const doFetch = opts.fetch ?? fetch;
  return createClient<paths>({
    baseUrl: hubUrlOf(hub),
    fetch: (input) =>
      fetchWithRetry((signal) => doFetch(new Request(input.clone(), { signal })), opts.retry, {}, {
        idempotent: IDEMPOTENT_METHODS.has(input.method),
      }),
  });
}

/** GET /info, read afresh: a hub's name, key and capabilities before joining it. */
export async function hubInfo(hub: HubTarget, opts: HubCallOptions = {}): Promise<HubInfo> {
  return (await hubCall(hub, "/info", {}, opts)).json() as Promise<HubInfo>;
}
