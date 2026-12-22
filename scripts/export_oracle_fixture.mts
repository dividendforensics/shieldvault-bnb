import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  createShieldedBatch,
  encodePayAddress,
  getPresetScenarios,
  issueSelectiveDisclosureReceipt,
  parseUsdtToMicro,
} from "../src/core/shieldEngine";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const outPath = path.resolve(__dirname, "..", "verification", "oracle-fixture.json");

const preset = getPresetScenarios()[0];
const batch = createShieldedBatch({
  title: preset.label,
  totalBudgetMicro: parseUsdtToMicro(preset.budgetUsdt),
  recipients: preset.recipients.map((r) => ({
    label: r.label,
    role: r.role,
    amountMicro: parseUsdtToMicro(r.amountUsdt),
    payAddress: encodePayAddress(r.label),
  })),
  deterministicNonce: "differential-oracle-bnb97-v2",
});

const receipt = issueSelectiveDisclosureReceipt(batch, "note-1", "SINGLE_RECIPIENT");

const fixture = {
  batchId: batch.batchId,
  poolId: batch.poolId,
  totalBudgetMicro: batch.totalBudgetMicro.toString(),
  merkleRoot: batch.merkleTree.root,
  notes: batch.notes.map((n) => ({
    noteId: n.noteId,
    amountMicro: n.amountMicro.toString(),
    blindingScalarHex: n.blindingScalarHex,
    pedersenCommitment: n.pedersenCommitment,
    payAddress: n.payAddress,
    commitment: n.commitment,
  })),
  balanceProof: batch.balanceProof,
  receiptDigest: receipt.receiptDigest,
};

fs.writeFileSync(outPath, JSON.stringify(fixture, null, 2), "utf8");
console.log(`ORACLE_FIXTURE_SAVED=${outPath} notes=${fixture.notes.length}`);
