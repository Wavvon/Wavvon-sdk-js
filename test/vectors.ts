import { existsSync, readFileSync } from "node:fs";
import { resolve } from "node:path";

export const vectorsPath = resolve(process.env.WAVVON_WIRE_VECTORS ?? "../../server/crates/identity/wire-vectors.json");
export const vectorsPresent = existsSync(vectorsPath);

type Json = string | number | boolean | null | Json[] | { [k: string]: Json };

function resolveRefs(v: Json, fixtures: Record<string, string>): Json {
  if (typeof v === "string" && v.startsWith("@")) {
    const f = fixtures[v.slice(1)];
    if (f === undefined) throw new Error(`unknown fixture ${v}`);
    return f;
  }
  if (Array.isArray(v)) return v.map((x) => resolveRefs(x, fixtures));
  if (v && typeof v === "object") return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, resolveRefs(x, fixtures)]));
  return v;
}

/** A vector from wire-vectors.json with `@fixture` references resolved. Only call when `vectorsPresent`. */
export function vector(name: string): Record<string, any> { // eslint-disable-line @typescript-eslint/no-explicit-any
  const file = JSON.parse(readFileSync(vectorsPath, "utf8")) as { fixtures: Record<string, string>; vectors: Record<string, Json> };
  const v = file.vectors[name];
  if (!v) throw new Error(`vector ${name} missing from ${vectorsPath}`);
  return resolveRefs(v, file.fixtures) as Record<string, any>; // eslint-disable-line @typescript-eslint/no-explicit-any
}

/** One fixture of wire-vectors.json. Only call when `vectorsPresent`. */
export function fixture(name: string): string {
  const file = JSON.parse(readFileSync(vectorsPath, "utf8")) as { fixtures: Record<string, string> };
  const f = file.fixtures[name];
  if (f === undefined) throw new Error(`unknown fixture ${name}`);
  return f;
}
