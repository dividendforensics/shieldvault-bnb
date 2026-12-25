import fs from "node:fs";
import { fileURLToPath } from "node:url";
import { beforeAll, describe, expect, it } from "vitest";
import { ensureAnomaWasmReady } from "../src/core/anomaAdapter";
import {
  buildPublicObserverView,
  createShieldedBatch,
  encodePayAddress,
  issueSelectiveDisclosureReceipt,
  parseUsdtToMicro,
  spendShieldedNote,
  verifySelectiveDisclosureReceipt,
} from "../src/core/shieldEngine";

beforeAll(async () => {
  const origFetch = globalThis.fetch;
  globalThis.fetch = async (input: RequestInfo | URL, init?: RequestInit) => {
    const urlStr = input instanceof URL ? input.toString() : typeof input === "string" ? input : input.url;
    if (urlStr.startsWith("file://") && urlStr.endsWith(".wasm")) {
      const buf = fs.readFileSync(fileURLToPath(urlStr));
      return new Response(buf, { status: 200, headers: { "Content-Type": "application/wasm" } });
    }
    return origFetch(input, init);
  };
  await ensureAnomaWasmReady();
});

describe("ShieldVault BNB Engine v4.0", () => {
  it("creates a CSPRNG shielded batch with valid ARM auth, 64-bit range proofs & zero leaked public observer fields", () => {
    const batch = createShieldedBatch({
      title: "DAO Payroll",
      totalBudgetMicro: parseUsdtToMicro("25000"),
      recipients: [
        { label: "Elena", role: "Lead", amountMicro: parseUsdtToMicro("8500"), payAddress: encodePayAddress() },
        { label: "Marcus", role: "ZK", amountMicro: parseUsdtToMicro("7250"), payAddress: encodePayAddress() },
      ],
    });

    expect(batch.notes.length).toBe(3); // 2 recipients + 1 change note
    expect(batch.allRangeProofsValid).toBe(true);
    expect(batch.balanceVerification.valid).toBe(true);
    expect(batch.armActionAuth.verifiedByWasm).toBe(true);

    const obs = buildPublicObserverView(batch);
    expect(obs.exposedAmounts).toBe("HIDDEN (0 leaked)");
    expect(obs.exposedRecipients).toBe("HIDDEN (0 leaked)");
    expect(JSON.stringify(obs)).not.toContain("Elena");
    expect(JSON.stringify(obs)).not.toContain("8500000000");
  });

  it("enforces double-spend nullifier rejection and Privacy Pools sanctioned exclusion", () => {
    const batch = createShieldedBatch({
      title: "Test Spend",
      totalBudgetMicro: parseUsdtToMicro("1000"),
      recipients: [
        { label: "Alice", role: "Dev", amountMicro: parseUsdtToMicro("600"), payAddress: encodePayAddress() },
        { label: "Bob", role: "Ops", amountMicro: parseUsdtToMicro("400"), payAddress: encodePayAddress() },
      ],
    });

    const n0 = batch.notes[0];
    const ok1 = spendShieldedNote(batch, n0.noteId, n0.spendingSecret);
    expect(ok1.ok).toBe(true);
    expect(ok1.code).toBe("SPEND_CONFIRMED");

    const replay = spendShieldedNote(ok1.updatedBatch, n0.noteId, n0.spendingSecret);
    expect(replay.ok).toBe(false);
    expect(replay.code).toBe("DOUBLE_SPEND_REJECTED");

    const sanctioned = spendShieldedNote(batch, n0.noteId, n0.spendingSecret, [n0.depositIndex]);
    expect(sanctioned.ok).toBe(false);
    expect(sanctioned.code).toBe("SANCTIONED_DEPOSIT_REJECTED");
  });

  it("issues & verifies 7/7 ARM-signed selective-disclosure receipts for both scopes", () => {
    const batch = createShieldedBatch({
      title: "Audit Batch",
      totalBudgetMicro: parseUsdtToMicro("10000"),
      recipients: [
        { label: "Elena", role: "Lead", amountMicro: parseUsdtToMicro("6000"), payAddress: encodePayAddress() },
        { label: "Sora", role: "Audit", amountMicro: parseUsdtToMicro("4000"), payAddress: encodePayAddress() },
      ],
    });

    const single = issueSelectiveDisclosureReceipt(batch, batch.notes[0].noteId, "SINGLE_RECIPIENT");
    const vSingle = verifySelectiveDisclosureReceipt(single, batch.merkleTree.root, batch.operatorAuthorityPkHex);
    expect(vSingle.verified).toBe(true);
    expect(vSingle.checks.length).toBe(7);
    expect(vSingle.checks.every((c) => c.passed)).toBe(true);

    const total = issueSelectiveDisclosureReceipt(batch, null, "BATCH_TOTAL");
    const vTotal = verifySelectiveDisclosureReceipt(total, batch.merkleTree.root, batch.operatorAuthorityPkHex);
    expect(vTotal.verified).toBe(true);
    expect(vTotal.checks.length).toBe(7);
    expect(vTotal.checks.every((c) => c.passed)).toBe(true);
  });
});
