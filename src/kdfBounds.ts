// What a file may ask Argon2id for: a hostile envelope must not make the
// opener allocate gigabytes or spin for minutes. Same bounds as the Rust SDK;
// m is in KiB.
const MAX_M = 1 << 20;
const MAX_T = 16;
const MAX_P = 16;

/** False for parameters that are out of bounds or that Argon2 itself rejects (m < 8p, a zero cost, a non-integer). */
export function kdfParamsAcceptable(m: unknown, t: unknown, p: unknown): boolean {
  if (![m, t, p].every((v) => typeof v === "number" && Number.isInteger(v))) return false;
  const [mm, tt, pp] = [m as number, t as number, p as number];
  return tt >= 1 && pp >= 1 && mm >= 8 * pp && mm <= MAX_M && tt <= MAX_T && pp <= MAX_P;
}
