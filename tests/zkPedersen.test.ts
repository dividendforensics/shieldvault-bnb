import fc from "fast-check";
import { describe, expect, it } from "vitest";
import {
  GENERATOR_G,
  GENERATOR_H,
  GENERATOR_H_HEX,
  MAX_UINT64,
  SECP256K1_N,
  compressPoint,
  decompressPoint,
  deriveBlindingScalar,
  generateRandomScalar,
  isOnCurve,
  modN,
  pedersenCommit,
  pointAdd,
  proveBalanceConservation,
  proveRange64,
  scalarToHex,
  verifyBalanceConservation,
  verifyPedersenOpening,
  verifyRange64,
} from "../src/core/zkPedersen";

describe("secp256k1 Pedersen + Schnorr NIZK + 64-bit Chaum-Pedersen Range Proofs (v4.0)", () => {
  it("uses valid NUMS generator H distinct from G on secp256k1", () => {
    expect(isOnCurve(GENERATOR_G)).toBe(true);
    expect(isOnCurve(GENERATOR_H)).toBe(true);
    expect(GENERATOR_H_HEX).not.toBe(compressPoint(GENERATOR_G));
    expect(decompressPoint(GENERATOR_H_HEX)).toEqual(GENERATOR_H);
  });

  it("generates distinct CSPRNG scalars in [1, N-1]", () => {
    const s1 = generateRandomScalar();
    const s2 = generateRandomScalar();
    expect(s1).not.toBe(s2);
    expect(s1 > 0n && s1 < SECP256K1_N).toBe(true);
    expect(s2 > 0n && s2 < SECP256K1_N).toBe(true);
  });

  it("proves & verifies valid 64-bit Chaum-Pedersen OR Range Proofs and rejects tampers", () => {
    const ctx = "deadbeef".repeat(8);
    const r = generateRandomScalar();
    const amt = 8_500_000_000n;
    const c = pedersenCommit(amt, r).compressedHex;
    const rp = proveRange64(amt, r, ctx);
    expect(verifyRange64(c, rp, ctx).valid).toBe(true);
    expect(verifyRange64(c, rp, "cafebabe".repeat(8)).valid).toBe(false);

    // Tamper single scalar in bit 0
    const bad = structuredClone(rp);
    bad.z0Hex[0] = scalarToHex(modN(BigInt("0x" + bad.z0Hex[0]) + 1n));
    expect(verifyRange64(c, bad, ctx).valid).toBe(false);

    // Reject out-of-range amount >= 2^64
    expect(() => proveRange64(MAX_UINT64 + 1n, r, ctx)).toThrow();
    expect(() => proveRange64(-1n, r, ctx)).toThrow();
  });

  it("verifies homomorphic balance conservation under fast-check fuzzing", () => {
    const root = "aa".repeat(32);
    fc.assert(
      fc.property(
        fc.array(fc.bigInt({ min: 1n, max: 1_000_000_000n }), { minLength: 1, maxLength: 5 }),
        (amounts) => {
          const total = amounts.reduce((a, b) => a + b, 0n);
          const scalars = amounts.map((_, i) => deriveBlindingScalar(`fuzz|${total}|${i}`));
          const cmts = amounts.map((v, i) => pedersenCommit(v, scalars[i]).compressedHex);
          const proof = proveBalanceConservation(cmts, total, scalars, root);
          expect(verifyBalanceConservation(cmts, total, root, proof).valid).toBe(true);
          expect(verifyBalanceConservation(cmts, total + 1n, root, proof).valid).toBe(false);
          expect(verifyPedersenOpening(amounts[0], scalarToHex(scalars[0]), cmts[0])).toBe(true);
          expect(verifyPedersenOpening(amounts[0] + 1n, scalarToHex(scalars[0]), cmts[0])).toBe(false);

          // Equal point check: homomorphic sum matches commit(total, sumR)
          const sumPt = cmts.reduce<ReturnType<typeof decompressPoint>>(
            (acc, h) => pointAdd(acc, decompressPoint(h)),
            null
          );
          const sumR = scalars.reduce((a, b) => modN(a + b), 0n);
          expect(compressPoint(sumPt)).toBe(pedersenCommit(total, sumR).compressedHex);
        }
      ),
      { numRuns: 20 }
    );
  });
});
