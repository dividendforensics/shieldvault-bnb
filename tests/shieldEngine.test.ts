import * as fc from "fast-check";
import { describe, expect, it } from "vitest";
import {
  buildMerkleTree,
  buildPublicObserverView,
  createShieldedBatch,
  encodePayAddress,
  formatMicroToUsdt,
  generateAssociationProof,
  getMerkleProof,
  issueSelectiveDisclosureReceipt,
  parseUsdtToMicro,
  spendShieldedNote,
  validatePayAddress,
  verifyMerkleProof,
  verifySelectiveDisclosureReceipt,
} from "../src/core/shieldEngine";

describe("ShieldVault BNB — Cryptographic & Privacy Engine", () => {
  it("encodes and validates official 135-byte Base58+CRC32 AnomaPay addresses deterministically", () => {
    const addr = encodePayAddress("Elena Park", "abcdef0123456789");
    expect(addr.length).toBeGreaterThan(160);
    expect(validatePayAddress(addr)).toBe(true);
    // Flip last character -> CRC32 checksum failure
    const corrupted = addr.slice(0, -1) + (addr.endsWith("A") ? "B" : "A");
    expect(validatePayAddress(corrupted)).toBe(false);
  });

  it("parses and formats exact micro-USDT without floating-point drift", () => {
    expect(parseUsdtToMicro("6500.25")).toBe(6_500_250_000n);
    expect(parseUsdtToMicro("0.000001")).toBe(1n);
    expect(formatMicroToUsdt(6_500_250_000n)).toBe("6,500.25 USDT");
    expect(formatMicroToUsdt(1n)).toBe("0.000001 USDT");
  });

  it("proves conservation across 200 fuzzed multi-recipient payroll batches", () => {
    fc.assert(
      fc.property(
        fc.array(fc.integer({ min: 1, max: 50_000_000 }), { minLength: 1, maxLength: 12 }),
        fc.integer({ min: 0, max: 10_000_000 }),
        (amounts, surplus) => {
          const allocated = amounts.reduce((a, b) => a + BigInt(b), 0n);
          const budget = allocated + BigInt(surplus);
          const recipients = amounts.map((a, idx) => ({
            label: `Member ${idx + 1}`,
            role: "Contributor",
            amountMicro: BigInt(a),
            payAddress: encodePayAddress(`Member ${idx + 1}`, `deadbeef${idx.toString(16).padStart(4, "0")}`),
          }));

          const batch = createShieldedBatch({
            title: "Fuzz Payroll",
            totalBudgetMicro: budget,
            recipients,
            deterministicNonce: `fuzz-${amounts.length}-${surplus}`,
          });

          const totalNotes = batch.notes.reduce((a, n) => a + n.amountMicro, 0n);
          expect(totalNotes).toBe(budget);
          expect(batch.changeMicro).toBe(BigInt(surplus));
        }
      ),
      { numRuns: 200 }
    );
  });

  it("verifies Merkle proofs and rejects 1-char tampers across 200 fuzzed trees", () => {
    fc.assert(
      fc.property(
        fc.array(fc.hexaString({ minLength: 64, maxLength: 64 }), { minLength: 1, maxLength: 16 }),
        fc.nat(),
        (leaves, rawIdx) => {
          const tree = buildMerkleTree(leaves);
          const idx = rawIdx % leaves.length;
          const proof = getMerkleProof(tree, idx);
          expect(verifyMerkleProof(leaves[idx], proof, tree.root)).toBe(true);

          const flipped = leaves[idx][0] === "0" ? "1" : "0";
          const tamperedLeaf = flipped + leaves[idx].slice(1);
          expect(verifyMerkleProof(tamperedLeaf, proof, tree.root)).toBe(false);
        }
      ),
      { numRuns: 200 }
    );
  });

  it("blocks double-spend nullifier replay attacks deterministically", () => {
    const batch = createShieldedBatch({
      title: "Replay Test",
      totalBudgetMicro: 10_000_000_000n,
      recipients: [
        {
          label: "Alice",
          role: "Lead",
          amountMicro: 6_000_000_000n,
          payAddress: encodePayAddress("Alice"),
        },
        {
          label: "Bob",
          role: "Eng",
          amountMicro: 4_000_000_000n,
          payAddress: encodePayAddress("Bob"),
        },
      ],
      deterministicNonce: "replay-1",
    });

    const first = spendShieldedNote(batch, batch.notes[0].noteId, batch.notes[0].spendingSecret);
    expect(first.ok).toBe(true);
    expect(first.code).toBe("SPEND_CONFIRMED");

    const replay = spendShieldedNote(
      first.updatedBatch,
      batch.notes[0].noteId,
      batch.notes[0].spendingSecret
    );
    expect(replay.ok).toBe(false);
    expect(replay.code).toBe("DOUBLE_SPEND_REJECTED");
  });

  it("rejects sanctioned deposits via Privacy Pools association-set check", () => {
    const batch = createShieldedBatch({
      title: "ASP Test",
      totalBudgetMicro: 5_000_000_000n,
      recipients: [
        {
          label: "Clean User",
          role: "Contributor",
          amountMicro: 3_000_000_000n,
          payAddress: encodePayAddress("Clean User"),
        },
        {
          label: "Flagged User",
          role: "Test",
          amountMicro: 2_000_000_000n,
          payAddress: encodePayAddress("Flagged User"),
        },
      ],
      sanctionedDepositIndices: [1],
      deterministicNonce: "asp-1",
    });

    const cleanProof = generateAssociationProof(batch, batch.notes[0].noteId);
    expect(cleanProof.isClean).toBe(true);
    expect(cleanProof.status).toBe("CLEAN_PROVENANCE_VERIFIED");

    const blockedSpend = spendShieldedNote(
      batch,
      batch.notes[1].noteId,
      batch.notes[1].spendingSecret
    );
    expect(blockedSpend.ok).toBe(false);
    expect(blockedSpend.code).toBe("SANCTIONED_DEPOSIT_REJECTED");
  });

  it("verifies selective-disclosure receipts, redacts siblings, and detects tampering", () => {
    const batch = createShieldedBatch({
      title: "Audit Test",
      totalBudgetMicro: 25_000_000_000n,
      recipients: [
        {
          label: "Elena Park",
          role: "Protocol Lead",
          amountMicro: 8_500_000_000n,
          payAddress: encodePayAddress("Elena Park"),
        },
        {
          label: "Marcus Chen",
          role: "ZK Engineer",
          amountMicro: 7_250_000_000n,
          payAddress: encodePayAddress("Marcus Chen"),
        },
        {
          label: "Sora Tanaka",
          role: "Auditor",
          amountMicro: 9_250_000_000n,
          payAddress: encodePayAddress("Sora Tanaka"),
        },
      ],
      deterministicNonce: "audit-1",
    });

    const receipt = issueSelectiveDisclosureReceipt(batch, "note-1", "SINGLE_RECIPIENT");
    expect(receipt.redactedSiblings.length).toBe(2);
    expect(
      receipt.redactedSiblings.every(
        (s) => s.amount === "REDACTED" && s.recipient === "REDACTED" && s.blindingScalar === "REDACTED"
      )
    ).toBe(true);

    const okResult = verifySelectiveDisclosureReceipt(receipt, batch.merkleTree.root);
    expect(okResult.verified).toBe(true);
    expect(okResult.code).toBe("VERIFIED");
    expect(okResult.checks.length).toBe(5);
    expect(okResult.checks.every((c) => c.passed)).toBe(true);

    const tampered = { ...receipt, disclosedAmountMicro: "8500000001" };
    const badResult = verifySelectiveDisclosureReceipt(tampered, batch.merkleTree.root);
    expect(badResult.verified).toBe(false);
    expect(badResult.code).toBe("TAMPER_DETECTED_DIGEST");
    expect(badResult.summary).toContain("DOUBLE FORGERY CAUGHT");

    const pubView = buildPublicObserverView(batch);
    expect(pubView.exposedAmounts).toContain("HIDDEN");
    expect(pubView.balanceProofStatus).toContain("VERIFIED");
    expect(pubView.pedersenCommitments.length).toBe(3);
    expect(JSON.stringify(pubView)).not.toContain("Elena Park");
    expect(JSON.stringify(pubView)).not.toContain("8500000000");
  });
});
