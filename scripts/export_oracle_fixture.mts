import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

// Node.js undici fetch() does not support file:// URLs; shim local .wasm reads for CLI fixture export ONLY.
const origFetch = globalThis.fetch;
globalThis.fetch = async (input: RequestInfo | URL, init?: RequestInit) => {
  const urlStr = input instanceof URL ? input.toString() : typeof input === "string" ? input : input.url;
  if (urlStr.startsWith("file://") && urlStr.endsWith(".wasm")) {
    const buf = fs.readFileSync(fileURLToPath(urlStr));
    return new Response(buf, { status: 200, headers: { "Content-Type": "application/wasm" } });
  }
  return origFetch(input, init);
};

import { ensureAnomaWasmReady } from "../src/core/anomaAdapter";
import {
  createShieldedBatch,
  encodePayAddress,
  issueSelectiveDisclosureReceipt,
  parseUsdtToMicro,
} from "../src/core/shieldEngine";

async function main() {
  const status = await ensureAnomaWasmReady();
  if (!status.ready) throw new Error(`ARM WASM init failed: ${status.error}`);

  const __dirname = path.dirname(fileURLToPath(import.meta.url));
  const outPath = path.resolve(__dirname, "..", "verification", "oracle-fixture.json");

  const recipients = [
    { label: "Elena Park", role: "Core Protocol Lead", amountUsdt: "8500", seed: "oracle-r0" },
    { label: "Marcus Chen", role: "ZK Circuit Engineer", amountUsdt: "7250", seed: "oracle-r1" },
    { label: "Sora Tanaka", role: "Security Auditor", amountUsdt: "5400", seed: "oracle-r2" },
    { label: "Devon Brooks", role: "Design Systems", amountUsdt: "3350", seed: "oracle-r3" },
  ];

  const batch = createShieldedBatch({
    title: "Global DAO Payroll (25,000 USDT) — Oracle Fixture v4.0",
    totalBudgetMicro: parseUsdtToMicro("25000"),
    recipients: recipients.map((r) => ({
      label: r.label,
      role: r.role,
      amountMicro: parseUsdtToMicro(r.amountUsdt),
      payAddress: encodePayAddress(r.seed),
      keyringSeedTag: r.seed,
    })),
    deterministicSeed: "differential-oracle-bnb97-v4",
  });

  const receipt = issueSelectiveDisclosureReceipt(batch, "note-1", "SINGLE_RECIPIENT");

  const fixture = {
    version: "4.0.0",
    batchId: batch.batchId,
    poolId: batch.poolId,
    batchSaltHex: batch.batchSaltHex,
    totalBudgetMicro: batch.totalBudgetMicro.toString(),
    merkleRoot: batch.merkleTree.root,
    operatorAuthorityPkHex: batch.operatorAuthorityPkHex,
    armActionTreeRootHex: batch.armActionAuth.actionTreeRootHex,
    armActionVerifiedByWasm: batch.armActionAuth.verifiedByWasm,
    notes: batch.notes.map((n) => ({
      noteId: n.noteId,
      leafIndex: n.leafIndex,
      amountMicro: n.amountMicro.toString(),
      blindingScalarHex: n.blindingScalarHex,
      pedersenCommitment: n.pedersenCommitment,
      armCommitment: n.armCommitment,
      armCiphertextHash: n.armCiphertextHash,
      commitment: n.commitment,
      rangeProofContextHex: n.rangeProofContextHex,
      rangeProof: n.rangeProof,
    })),
    balanceProof: batch.balanceProof,
    receiptSignatureHex: receipt.signatureHex,
  };

  fs.writeFileSync(outPath, JSON.stringify(fixture, null, 2), "utf8");
  console.log(`ORACLE_FIXTURE_V4_SAVED=${outPath} notes=${fixture.notes.length} rangeBits=64`);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
