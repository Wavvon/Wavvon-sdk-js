import { HubError } from "./errors.js";
import { fetchWithRetry, type RetryOptions } from "./retry.js";

/**
 * Where to sign in for a hub whose /info names a `farm_url`. A genuine farm
 * hosts its hubs under its own origin, so a `farm_url` on any other origin is
 * one a hostile hub chose: signing in there would hand it a token that works
 * on every hub of that farm (Wavvon-server#294). It is ignored and the hub
 * itself is asked.
 */
export function farmAuthUrl(farmUrl: string | null | undefined, hubUrl: string): string {
  if (!farmUrl) return hubUrl;
  try {
    return new URL(farmUrl).origin === new URL(hubUrl).origin ? farmUrl.replace(/\/+$/, "") : hubUrl;
  } catch {
    return hubUrl;
  }
}

/**
 * A farm token carries no invite, and on an invite-only hub the hub refuses a
 * non-member holding one. Probes `/me` first rather than redeeming blindly:
 * `/join/{code}` spends an invite use even for a member. Without a code the
 * refusal is rethrown. Any other probe failure is left for the first real
 * request to report.
 */
export async function admitFarmToken(
  hubUrl: string,
  token: string,
  inviteCode: string | undefined,
  opts: { fetch?: typeof fetch; retry?: RetryOptions } = {},
): Promise<void> {
  const doFetch = opts.fetch ?? fetch;
  const call = (path: string, method: string) =>
    fetchWithRetry(
      (signal) => doFetch(`${hubUrl}${path}`, { method, headers: { Authorization: `Bearer ${token}` }, signal }),
      opts.retry,
      {},
      { idempotent: method === "GET" },
    );
  const probe = await call("/me", "GET");
  if (probe.ok) return;
  const text = await probe.text();
  if (!(probe.status === 403 && /requires an invite code/i.test(text))) return;
  if (!inviteCode) throw new HubError(probe.status, text);
  const joined = await call(`/join/${encodeURIComponent(inviteCode)}`, "POST");
  if (!joined.ok) throw new HubError(joined.status, await joined.text(), joined.headers);
}
