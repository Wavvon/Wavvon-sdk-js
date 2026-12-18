import { describe, expect, it } from "vitest";
import { bytesToHex } from "../src/bytes.js";
import { derivePrefsBlobKey, dhPublicKeyOf, dhScalarFromSeed, identityFromSeed, masterSeedFromEntropy, unwrapDhScalar, wrapBlobKey } from "../src/index.js";

const ENTROPY = Array.from({ length: 32 }, (_, i) => (i + 1).toString(16).padStart(2, "0")).join("");

describe("master derivation", () => {
  it("matches the desktop's master seed and prefs-blob key for a fixed entropy", () => {
    const master = bytesToHex(masterSeedFromEntropy(ENTROPY));
    expect(master).toBe("5a5d527b13bccb7a21160cbe6d433b0c59e2793f27df43b74759da500b3b78c0");
    expect(bytesToHex(derivePrefsBlobKey(master))).toBe("1b9b7050c27e40bccaef1efec2981dfc4b676093619782655a5427c1d08eaedd");
  });

  it("derives the same DH scalar as identityFromSeed", () => {
    const id = identityFromSeed(ENTROPY);
    const scalar = dhScalarFromSeed(ENTROPY);
    expect(dhPublicKeyOf(scalar)).toBe(id.dhPublicKey);
    expect(unwrapDhScalar(wrapBlobKey(scalar, id.publicKey), ENTROPY)).toBe(bytesToHex(scalar));
  });

  it("refuses a seed of the wrong length", () => {
    expect(() => masterSeedFromEntropy("00")).toThrow(TypeError);
  });
});
