import { resolve } from "node:path";
import { build } from "vite";
import { describe, expect, it } from "vitest";

describe("browser bundle", () => {
  it("does not pull werift in", { timeout: 60_000 }, async () => {
    const out = (await build({
      configFile: false,
      logLevel: "silent",
      root: resolve(import.meta.dirname, ".."),
      build: {
        write: false,
        minify: false,
        lib: { entry: "src/index.ts", formats: ["es"], fileName: "browser" },
        rollupOptions: { external: [/^node:/] },
      },
    })) as { output: { type: string; code?: string; moduleIds?: string[]; modules?: Record<string, unknown> }[] }[];
    const chunks = out.flatMap((o) => o.output).filter((c) => c.type === "chunk");
    const ids = chunks.flatMap((c) => c.moduleIds ?? Object.keys(c.modules ?? {}));
    expect(ids.length).toBeGreaterThan(10);
    expect(ids.filter((id) => /node_modules[\\/]werift/.test(id))).toEqual([]);
    const code = chunks.map((c) => c.code ?? "").join("\n");
    expect(code).not.toMatch(/import\(\s*["']werift["']\s*\)/);
    expect(code.length).toBeLessThan(2_000_000);
  });

  it("keeps the worker entry free of werift, sockets and the room", { timeout: 60_000 }, async () => {
    const out = (await build({
      configFile: false,
      logLevel: "silent",
      root: resolve(import.meta.dirname, ".."),
      build: {
        write: false,
        minify: false,
        lib: { entry: "src/voiceSealer.ts", formats: ["es"], fileName: "sealer" },
        rollupOptions: { external: [/^node:/] },
      },
    })) as { output: { type: string; code?: string; moduleIds?: string[]; modules?: Record<string, unknown> }[] }[];
    const chunks = out.flatMap((o) => o.output).filter((c) => c.type === "chunk");
    const ids = chunks.flatMap((c) => c.moduleIds ?? Object.keys(c.modules ?? {}));
    expect(ids.length).toBeGreaterThan(3);
    expect(ids.filter((id) => /node_modules[\\/]werift/.test(id))).toEqual([]);
    expect(ids.filter((id) => /src[\\/](events|client|voice|voiceTransport\w*|voiceOps|auth)\.ts$/.test(id))).toEqual([]);
    const code = chunks.map((c) => c.code ?? "").join("\n");
    expect(code).not.toMatch(/WebSocket|RTCPeerConnection|werift/);
    expect(code.length).toBeLessThan(100_000);
  });
});
