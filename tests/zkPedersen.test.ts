import * as fc from "fast-check";
import { describe, expect, it } from "vitest";
import {
  GENERATOR_G,
  GENERATOR_G_HEX,
  GENERATOR_H,
  GENERATOR_H_HEX,
  deriveBlindingScalar,
  isOnCurve,
  pedersenCommit,
  proveBalanceConservation,
  scalarToHex,
  verifyBalanceConservation,
  verifyPedersenOpening,
} from "../src/core/zkPedersen";
import poolArtifact from "../src/generated/ShieldVaultPoolArtifact.json";

describe("secp256k1 Pedersen Commitments & Fiat-Shamir Schnorr NIZK", () => {
  it("derives valid on-curve generators G and NUMS H with H != G", () => {
    expect(isOnCurve(GENERATOR_G)).toBe(true);
    expect(isOnCurve(GENERATOR_H)).toBe(true);
    expect(GENERATOR_H_HEX).not.toBe(GENERATOR_G_HEX);
    expect(GENERATOR_H_HEX.length).toBe(66);
  });

  it("verifies valid Pedersen openings and rejects +1 micro-USDT forgery", () => {
    const r = deriveBlindingScalar("test-opening-seed");
    const c = pedersenCommit(8_500_000_000n, r);
    expect(verifyPedersenOpening(8_500_000_000n, scalarToHex(r), c.compressedHex)).toBe(true);
    expect(verifyPedersenOpening(8_500_000_001n, scalarToHex(r), c.compressedHex)).toBe(false);
  });

  it("proves and verifies homomorphic balance conservation across 200 fuzzed payrolls", () => {
    fc.assert(
      fc.property(
        fc.array(fc.integer({ min: 1, max: 100_000_000 }), { minLength: 1, maxLength: 6 }),
        fc.integer({ min: 0, max: 50_000_000 }),
        (amounts, surplus) => {
          const scalars: bigint[] = [];
          const commits: string[] = [];
          let total = BigInt(surplus);

          amounts.forEach((amt, idx) => {
            total += BigInt(amt);
            const r = deriveBlindingScalar(`fz|${amounts.length}|${surplus}|${idx}|${amt}`);
            scalars.push(r);
            commits.push(pedersenCommit(BigInt(amt), r).compressedHex);
          });

          if (surplus > 0) {
            const rc = deriveBlindingScalar(`fz-change|${amounts.length}|${surplus}`);
            scalars.push(rc);
            commits.push(pedersenCommit(BigInt(surplus), rc).compressedHex);
          }

          const root = "ab".repeat(32);
          const proof = proveBalanceConservation(commits, total, scalars, root);
          const ok = verifyBalanceConservation(commits, total, root, proof);
          expect(ok.valid).toBe(true);

          // Forged total (+1 micro-USDT) MUST fail
          const badTotal = verifyBalanceConservation(commits, total + 1n, root, proof);
          expect(badTotal.valid).toBe(false);

          // Tampered Schnorr response z MUST fail
          const flipped = proof.responseZHex[0] === "0" ? "1" : "0";
          const badZ = verifyBalanceConservation(commits, total, root, {
            ...proof,
            responseZHex: flipped + proof.responseZHex.slice(1),
          });
          expect(badZ.valid).toBe(false);
        }
      ),
      { numRuns: 200 }
    );
  });

  it("emits valid solc 0.8.24 bytecode with 0 errors and 0 warnings", () => {
    expect(poolArtifact.errorsCount).toBe(0);
    expect(poolArtifact.warningsCount).toBe(0);
    expect(poolArtifact.compilerVersion).toContain("0.8.24");
    expect(poolArtifact.bytecode.startsWith("0x")).toBe(true);
    expect(poolArtifact.bytecodeBytes).toBeGreaterThan(1500);
    const sigs = Object.keys(poolArtifact.methodIdentifiers);
    expect(sigs.some((s) => s.startsWith("anchorBatchWithProof("))).toBe(true);
    expect(sigs.some((s) => s.startsWith("withdrawWithNullifier("))).toBe(true);
    expect(sigs.some((s) => s.startsWith("anchorAuditReceipt("))).toBe(true);
  });
});
