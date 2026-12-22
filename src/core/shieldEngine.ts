import { sha256 } from "./sha256";
import {
  deriveBlindingScalar,
  pedersenCommit,
  proveBalanceConservation,
  scalarToHex,
  verifyBalanceConservation,
  verifyPedersenOpening,
  type PedersenBalanceProof,
  type PedersenBalanceVerification,
} from "./zkPedersen";

export const MICRO_PER_USDT = 1_000_000n;
export const SHIELD_POOL_CONTRACT = "0x5h1e1d0000000000000000000000000000000097"; // Illustrative label when sandboxed

export interface RecipientDraft {
  id: string;
  label: string;
  role: string;
  amountUsdt: string; // human decimal string, e.g. "6500.25"
  payAddress: string;
}

export interface ShieldedNote {
  noteId: string;
  leafIndex: number;
  label: string;
  role: string;
  isChange: boolean;
  amountMicro: bigint;
  payAddress: string;
  blindingSalt: string;
  blindingScalarHex: string; // secp256k1 scalar r_i mod n
  pedersenCommitment: string; // 33-byte compressed secp256k1 point C_i = v_i*G + r_i*H
  spendingSecret: string;
  commitment: string; // SHA-256 Merkle leaf binding pedersenCommitment + payAddress + poolId
  nullifier: string;
  depositIndex: number;
}

export interface MerkleProofStep {
  sibling: string;
  position: "left" | "right";
}

export interface MerkleTree {
  leaves: string[];
  levels: string[][];
  root: string;
}

export interface AssociationProof {
  cleanSetId: string;
  associationSetRoot: string;
  noteCommitment: string;
  depositIndex: number;
  isClean: boolean;
  status: "CLEAN_PROVENANCE_VERIFIED" | "SANCTIONED_DEPOSIT_REJECTED";
  reason: string;
  proofHash: string;
}

export interface ShieldedBatch {
  batchId: string;
  title: string;
  poolId: string;
  cleanSetId: string;
  createdAtIso: string;
  txHashPreview: string;
  totalBudgetMicro: bigint;
  allocatedMicro: bigint;
  changeMicro: bigint;
  notes: ShieldedNote[];
  merkleTree: MerkleTree;
  cleanSetCommitments: string[];
  associationSetRoot: string;
  sanctionedDepositIndices: number[];
  spentNullifiers: string[];
  balanceProof: PedersenBalanceProof;
  balanceVerification: PedersenBalanceVerification;
}

export interface SpendResult {
  ok: boolean;
  code:
    | "SPEND_CONFIRMED"
    | "DOUBLE_SPEND_REJECTED"
    | "SANCTIONED_DEPOSIT_REJECTED"
    | "INVALID_MERKLE_PROOF"
    | "INVALID_SECRET";
  message: string;
  nullifier: string;
  merkleRoot: string;
  associationSetRoot: string;
  txReceiptHash?: string;
  updatedBatch: ShieldedBatch;
}

export type DisclosureScope = "SINGLE_RECIPIENT" | "BATCH_TOTAL";

export interface SelectiveDisclosureReceipt {
  version: "SHIELDVAULT_AUDIT_V2";
  receiptId: string;
  batchId: string;
  scope: DisclosureScope;
  merkleRoot: string;
  associationSetRoot: string;
  issuedAtIso: string;
  viewingKeyHash: string;
  disclosedNoteId: string | null;
  disclosedRecipientLabel: string | null;
  disclosedPayAddress: string | null;
  disclosedAmountMicro: string; // serialized bigint string
  disclosedCommitment: string | null;
  disclosedPedersenCommitment: string | null;
  disclosedBlindingScalarHex: string | null; // ONLY for the disclosed note
  batchTotalBudgetMicro: string;
  batchPedersenCommitments: string[]; // opaque EC points only (zero sibling salaries/scalars)
  batchBalanceProof: PedersenBalanceProof;
  merkleProof: MerkleProofStep[];
  redactedSiblings: Array<{
    slot: number;
    commitmentPrefix: string;
    pedersenPrefix: string;
    recipient: "REDACTED";
    amount: "REDACTED";
    blindingScalar: "REDACTED";
  }>;
  receiptDigest: string;
}

export interface ReceiptVerificationResult {
  verified: boolean;
  code:
    | "VERIFIED"
    | "TAMPER_DETECTED_DIGEST"
    | "TAMPER_DETECTED_PEDERSEN_OPENING"
    | "TAMPER_DETECTED_BALANCE_NIZK"
    | "TAMPER_DETECTED_MERKLE_PROOF"
    | "MERKLE_ROOT_MISMATCH";
  summary: string;
  checks: Array<{ name: string; passed: boolean; detail: string }>;
}

export interface PublicObserverView {
  network: string;
  txHashPreview: string;
  poolId: string;
  merkleRoot: string;
  associationSetRoot: string;
  leafCount: number;
  commitments: string[];
  pedersenCommitments: string[];
  balanceProofStatus: string;
  balanceProofHash: string;
  spentNullifiers: string[];
  exposedAmounts: "HIDDEN (0 leaked)";
  exposedRecipients: "HIDDEN (0 leaked)";
}

export function slugifyLabel(label: string): string {
  const clean = label
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "")
    .slice(0, 12);
  return clean || "recipient";
}

export function encodePayAddress(label: string, seedHex?: string): string {
  const slug = slugifyLabel(label);
  const material = seedHex ?? sha256(`ANOMAPAY_KEY_V1|${label}`);
  const pubTag = material.slice(0, 10).toLowerCase();
  const body = `bnb97:pv1_${slug}_${pubTag}`;
  const checksum = sha256(`ANOMAPAY_CHK_V1|${body}`).slice(0, 8);
  return `anomapay:${body}_${checksum}`;
}

export function validatePayAddress(addr: string): boolean {
  const trimmed = addr.trim();
  const prefix = "anomapay:";
  if (!trimmed.startsWith(prefix)) return false;
  const rest = trimmed.slice(prefix.length);
  const lastUnderscore = rest.lastIndexOf("_");
  if (lastUnderscore <= 0) return false;
  const body = rest.slice(0, lastUnderscore);
  const checksum = rest.slice(lastUnderscore + 1);
  if (!/^bnb97:pv1_[a-z0-9]+_[a-f0-9]{10}$/.test(body)) return false;
  if (!/^[a-f0-9]{8}$/.test(checksum)) return false;
  const expected = sha256(`ANOMAPAY_CHK_V1|${body}`).slice(0, 8);
  return checksum === expected;
}

export function parseUsdtToMicro(input: string): bigint {
  const cleaned = input.replace(/,/g, "").trim();
  if (!/^\d+(\.\d{1,6})?$/.test(cleaned)) {
    throw new Error(`Invalid USDT amount: "${input}" (max 6 decimals)`);
  }
  const [wholePart, fracPart = ""] = cleaned.split(".");
  const paddedFrac = fracPart.padEnd(6, "0");
  return BigInt(wholePart) * MICRO_PER_USDT + BigInt(paddedFrac);
}

export function formatMicroToUsdt(micro: bigint): string {
  const negative = micro < 0n;
  const abs = negative ? -micro : micro;
  const whole = abs / MICRO_PER_USDT;
  const frac = abs % MICRO_PER_USDT;
  const wholeStr = whole.toString().replace(/\B(?=(\d{3})+(?!\d))/g, ",");
  if (frac === 0n) return `${negative ? "-" : ""}${wholeStr} USDT`;
  const fracStr = frac.toString().padStart(6, "0").replace(/0+$/, "");
  return `${negative ? "-" : ""}${wholeStr}.${fracStr} USDT`;
}

export function hashPair(left: string, right: string): string {
  return sha256(`MERKLE_NODE_V1|${left}|${right}`);
}

export function buildMerkleTree(leaves: string[]): MerkleTree {
  if (leaves.length === 0) {
    const emptyRoot = sha256("MERKLE_EMPTY_V1");
    return { leaves: [], levels: [[emptyRoot]], root: emptyRoot };
  }
  const levels: string[][] = [leaves.slice()];
  while (levels[levels.length - 1].length > 1) {
    const current = levels[levels.length - 1];
    const next: string[] = [];
    for (let i = 0; i < current.length; i += 2) {
      const left = current[i];
      const right = i + 1 < current.length ? current[i + 1] : current[i];
      next.push(hashPair(left, right));
    }
    levels.push(next);
  }
  return {
    leaves: leaves.slice(),
    levels,
    root: levels[levels.length - 1][0],
  };
}

export function getMerkleProof(tree: MerkleTree, leafIndex: number): MerkleProofStep[] {
  if (leafIndex < 0 || leafIndex >= tree.leaves.length) {
    throw new Error(`Merkle leaf index out of bounds: ${leafIndex}`);
  }
  const proof: MerkleProofStep[] = [];
  let idx = leafIndex;
  for (let level = 0; level < tree.levels.length - 1; level++) {
    const row = tree.levels[level];
    const isRight = idx % 2 === 1;
    const siblingIdx = isRight ? idx - 1 : idx + 1;
    const sibling = siblingIdx < row.length ? row[siblingIdx] : row[idx];
    proof.push({
      sibling,
      position: isRight ? "left" : "right",
    });
    idx = Math.floor(idx / 2);
  }
  return proof;
}

export function verifyMerkleProof(
  leaf: string,
  proof: MerkleProofStep[],
  expectedRoot: string
): boolean {
  let acc = leaf;
  for (const step of proof) {
    if (step.position === "left") {
      acc = hashPair(step.sibling, acc);
    } else {
      acc = hashPair(acc, step.sibling);
    }
  }
  return acc === expectedRoot;
}

/**
 * Merkle leaf binds the elliptic-curve Pedersen commitment point C_i (never plaintext amount!).
 */
export function computeCommitment(
  pedersenCommitmentHex: string,
  payAddress: string,
  poolId: string
): string {
  return sha256(`SHIELD_NOTE_V2|${pedersenCommitmentHex}|${payAddress}|${poolId}`);
}

export function computeNullifier(commitment: string, spendingSecret: string): string {
  return sha256(`SHIELD_NULLIFIER_V1|${commitment}|${spendingSecret}`);
}

export function createShieldedBatch(params: {
  title: string;
  totalBudgetMicro: bigint;
  recipients: Array<{
    label: string;
    role: string;
    amountMicro: bigint;
    payAddress: string;
  }>;
  poolId?: string;
  cleanSetId?: string;
  sanctionedDepositIndices?: number[];
  deterministicNonce?: string;
}): ShieldedBatch {
  const {
    title,
    totalBudgetMicro,
    recipients,
    poolId = "BNB97-SHIELD-POOL-01",
    cleanSetId = "ASP-BNB-CLEAN-2026-Q4",
    sanctionedDepositIndices = [],
    deterministicNonce = `${Date.now()}`,
  } = params;

  if (totalBudgetMicro <= 0n) {
    throw new Error("Total budget must be strictly positive.");
  }
  if (recipients.length === 0) {
    throw new Error("At least one recipient is required.");
  }

  let allocatedMicro = 0n;
  for (const r of recipients) {
    if (r.amountMicro <= 0n) {
      throw new Error(`Recipient "${r.label}" must have a positive amount.`);
    }
    if (!validatePayAddress(r.payAddress)) {
      throw new Error(`Invalid AnomaPay address for "${r.label}".`);
    }
    allocatedMicro += r.amountMicro;
  }

  if (allocatedMicro > totalBudgetMicro) {
    throw new Error(
      `Recipients total (${formatMicroToUsdt(allocatedMicro)}) exceeds treasury budget (${formatMicroToUsdt(totalBudgetMicro)}).`
    );
  }

  const changeMicro = totalBudgetMicro - allocatedMicro;
  const notes: ShieldedNote[] = [];
  const blindingScalars: bigint[] = [];

  recipients.forEach((r, idx) => {
    const salt = sha256(`SALT_V2|${deterministicNonce}|${idx}|${r.payAddress}`).slice(0, 32);
    const blindingScalar = deriveBlindingScalar(`${deterministicNonce}|${idx}|${r.payAddress}|${poolId}`);
    const pedersen = pedersenCommit(r.amountMicro, blindingScalar);
    const spendingSecret = sha256(
      `SECRET_V2|${deterministicNonce}|${idx}|${r.label}|${r.payAddress}`
    ).slice(0, 32);
    const commitment = computeCommitment(pedersen.compressedHex, r.payAddress, poolId);
    const nullifier = computeNullifier(commitment, spendingSecret);

    blindingScalars.push(blindingScalar);
    notes.push({
      noteId: `note-${idx + 1}`,
      leafIndex: idx,
      label: r.label,
      role: r.role,
      isChange: false,
      amountMicro: r.amountMicro,
      payAddress: r.payAddress,
      blindingSalt: salt,
      blindingScalarHex: scalarToHex(blindingScalar),
      pedersenCommitment: pedersen.compressedHex,
      spendingSecret,
      commitment,
      nullifier,
      depositIndex: idx,
    });
  });

  if (changeMicro > 0n) {
    const idx = notes.length;
    const changeAddr = encodePayAddress("treasurychange", sha256(`TREASURY|${poolId}`));
    const salt = sha256(`SALT_CHANGE_V2|${deterministicNonce}|${idx}`).slice(0, 32);
    const blindingScalar = deriveBlindingScalar(`CHANGE|${deterministicNonce}|${idx}|${poolId}`);
    const pedersen = pedersenCommit(changeMicro, blindingScalar);
    const spendingSecret = sha256(`SECRET_CHANGE_V2|${deterministicNonce}|${idx}`).slice(0, 32);
    const commitment = computeCommitment(pedersen.compressedHex, changeAddr, poolId);
    const nullifier = computeNullifier(commitment, spendingSecret);

    blindingScalars.push(blindingScalar);
    notes.push({
      noteId: `note-change`,
      leafIndex: idx,
      label: "Treasury Change Note",
      role: "Shielded Reserve",
      isChange: true,
      amountMicro: changeMicro,
      payAddress: changeAddr,
      blindingSalt: salt,
      blindingScalarHex: scalarToHex(blindingScalar),
      pedersenCommitment: pedersen.compressedHex,
      spendingSecret,
      commitment,
      nullifier,
      depositIndex: idx,
    });
  }

  const sumCheck = notes.reduce((acc, n) => acc + n.amountMicro, 0n);
  if (sumCheck !== totalBudgetMicro) {
    throw new Error("Conservation invariant violated.");
  }

  const merkleTree = buildMerkleTree(notes.map((n) => n.commitment));
  const cleanSetCommitments = notes
    .filter((n) => !sanctionedDepositIndices.includes(n.depositIndex))
    .map((n) => n.commitment);
  const associationSetRoot = buildMerkleTree(cleanSetCommitments).root;
  const batchId = `BATCH-${sha256(`${title}|${merkleTree.root}`).slice(0, 8).toUpperCase()}`;
  const txHashPreview = `0x${sha256(`BNB97_TX|${batchId}|${merkleTree.root}`)}`;

  const pedersenCommitments = notes.map((n) => n.pedersenCommitment);
  const balanceProof = proveBalanceConservation(
    pedersenCommitments,
    totalBudgetMicro,
    blindingScalars,
    merkleTree.root
  );
  const balanceVerification = verifyBalanceConservation(
    pedersenCommitments,
    totalBudgetMicro,
    merkleTree.root,
    balanceProof
  );

  return {
    batchId,
    title,
    poolId,
    cleanSetId,
    createdAtIso: new Date().toISOString(),
    txHashPreview,
    totalBudgetMicro,
    allocatedMicro,
    changeMicro,
    notes,
    merkleTree,
    cleanSetCommitments,
    associationSetRoot,
    sanctionedDepositIndices: [...sanctionedDepositIndices],
    spentNullifiers: [],
    balanceProof,
    balanceVerification,
  };
}

export function generateAssociationProof(
  batch: ShieldedBatch,
  noteId: string,
  overrideSanctionedIndices?: number[]
): AssociationProof {
  const note = batch.notes.find((n) => n.noteId === noteId);
  if (!note) {
    throw new Error(`Note not found: ${noteId}`);
  }
  const sanctioned = overrideSanctionedIndices ?? batch.sanctionedDepositIndices;
  const isClean = !sanctioned.includes(note.depositIndex);
  const activeCleanCommitments = batch.notes
    .filter((n) => !sanctioned.includes(n.depositIndex))
    .map((n) => n.commitment);
  const assocRoot = buildMerkleTree(activeCleanCommitments).root;
  const status = isClean ? "CLEAN_PROVENANCE_VERIFIED" : "SANCTIONED_DEPOSIT_REJECTED";
  const reason = isClean
    ? `Deposit #${note.depositIndex} is included in clean association set ${batch.cleanSetId} with zero identity disclosure.`
    : `Deposit #${note.depositIndex} is flagged by the Privacy Pools exclusion list and blocked from withdrawing into clean pools.`;

  return {
    cleanSetId: batch.cleanSetId,
    associationSetRoot: assocRoot,
    noteCommitment: note.commitment,
    depositIndex: note.depositIndex,
    isClean,
    status,
    reason,
    proofHash: sha256(`ASSOC_PROOF_V1|${assocRoot}|${note.commitment}|${status}`),
  };
}

export function spendShieldedNote(
  batch: ShieldedBatch,
  noteId: string,
  spendingSecret: string,
  overrideSanctionedIndices?: number[]
): SpendResult {
  const note = batch.notes.find((n) => n.noteId === noteId);
  if (!note) {
    return {
      ok: false,
      code: "INVALID_MERKLE_PROOF",
      message: `Note ${noteId} does not exist in batch ${batch.batchId}.`,
      nullifier: "",
      merkleRoot: batch.merkleTree.root,
      associationSetRoot: batch.associationSetRoot,
      updatedBatch: batch,
    };
  }

  const derivedNullifier = computeNullifier(note.commitment, spendingSecret);
  if (derivedNullifier !== note.nullifier) {
    return {
      ok: false,
      code: "INVALID_SECRET",
      message: "Spending secret does not match note commitment nullifier preimage.",
      nullifier: derivedNullifier,
      merkleRoot: batch.merkleTree.root,
      associationSetRoot: batch.associationSetRoot,
      updatedBatch: batch,
    };
  }

  const proof = getMerkleProof(batch.merkleTree, note.leafIndex);
  if (!verifyMerkleProof(note.commitment, proof, batch.merkleTree.root)) {
    return {
      ok: false,
      code: "INVALID_MERKLE_PROOF",
      message: "Merkle inclusion proof failed against published pool root.",
      nullifier: derivedNullifier,
      merkleRoot: batch.merkleTree.root,
      associationSetRoot: batch.associationSetRoot,
      updatedBatch: batch,
    };
  }

  const assoc = generateAssociationProof(batch, noteId, overrideSanctionedIndices);
  if (!assoc.isClean) {
    return {
      ok: false,
      code: "SANCTIONED_DEPOSIT_REJECTED",
      message: assoc.reason,
      nullifier: derivedNullifier,
      merkleRoot: batch.merkleTree.root,
      associationSetRoot: assoc.associationSetRoot,
      updatedBatch: batch,
    };
  }

  if (batch.spentNullifiers.includes(derivedNullifier)) {
    return {
      ok: false,
      code: "DOUBLE_SPEND_REJECTED",
      message: `Nullifier ${derivedNullifier.slice(0, 14)}... is ALREADY SPENT on-chain. Replay attack blocked deterministically.`,
      nullifier: derivedNullifier,
      merkleRoot: batch.merkleTree.root,
      associationSetRoot: assoc.associationSetRoot,
      updatedBatch: batch,
    };
  }

  const updatedBatch: ShieldedBatch = {
    ...batch,
    associationSetRoot: assoc.associationSetRoot,
    spentNullifiers: [...batch.spentNullifiers, derivedNullifier],
  };

  const txReceiptHash = `0x${sha256(`WITHDRAW_RECEIPT_V1|${derivedNullifier}|${batch.merkleTree.root}`)}`;
  return {
    ok: true,
    code: "SPEND_CONFIRMED",
    message: `Shielded note claimed cleanly. Nullifier recorded (${derivedNullifier.slice(0, 14)}...) with zero amount or sender linkage leaked.`,
    nullifier: derivedNullifier,
    merkleRoot: batch.merkleTree.root,
    associationSetRoot: assoc.associationSetRoot,
    txReceiptHash,
    updatedBatch,
  };
}

function computeReceiptDigest(receipt: Omit<SelectiveDisclosureReceipt, "receiptDigest">): string {
  const canonical = JSON.stringify({
    version: receipt.version,
    receiptId: receipt.receiptId,
    batchId: receipt.batchId,
    scope: receipt.scope,
    merkleRoot: receipt.merkleRoot,
    associationSetRoot: receipt.associationSetRoot,
    viewingKeyHash: receipt.viewingKeyHash,
    disclosedNoteId: receipt.disclosedNoteId,
    disclosedRecipientLabel: receipt.disclosedRecipientLabel,
    disclosedPayAddress: receipt.disclosedPayAddress,
    disclosedAmountMicro: receipt.disclosedAmountMicro,
    disclosedCommitment: receipt.disclosedCommitment,
    disclosedPedersenCommitment: receipt.disclosedPedersenCommitment,
    disclosedBlindingScalarHex: receipt.disclosedBlindingScalarHex,
    batchTotalBudgetMicro: receipt.batchTotalBudgetMicro,
    batchPedersenCommitments: receipt.batchPedersenCommitments,
    batchBalanceProofHash: receipt.batchBalanceProof.proofHash,
    merkleProof: receipt.merkleProof,
    redactedSiblings: receipt.redactedSiblings,
  });
  return sha256(`AUDIT_RECEIPT_V2|${canonical}`);
}

export function issueSelectiveDisclosureReceipt(
  batch: ShieldedBatch,
  noteId: string | null,
  scope: DisclosureScope = "SINGLE_RECIPIENT"
): SelectiveDisclosureReceipt {
  const viewingKeyHash = sha256(`VIEWING_KEY_V2|${batch.batchId}|${scope}|${noteId ?? "ALL"}`);
  const receiptId = `REC-${sha256(`${viewingKeyHash}|${batch.merkleTree.root}`).slice(0, 10).toUpperCase()}`;
  const batchPedersenCommitments = batch.notes.map((n) => n.pedersenCommitment);

  if (scope === "BATCH_TOTAL" || !noteId) {
    const base: Omit<SelectiveDisclosureReceipt, "receiptDigest"> = {
      version: "SHIELDVAULT_AUDIT_V2",
      receiptId,
      batchId: batch.batchId,
      scope: "BATCH_TOTAL",
      merkleRoot: batch.merkleTree.root,
      associationSetRoot: batch.associationSetRoot,
      issuedAtIso: new Date().toISOString(),
      viewingKeyHash,
      disclosedNoteId: null,
      disclosedRecipientLabel: null,
      disclosedPayAddress: null,
      disclosedAmountMicro: batch.totalBudgetMicro.toString(),
      disclosedCommitment: null,
      disclosedPedersenCommitment: null,
      disclosedBlindingScalarHex: null,
      batchTotalBudgetMicro: batch.totalBudgetMicro.toString(),
      batchPedersenCommitments,
      batchBalanceProof: batch.balanceProof,
      merkleProof: [],
      redactedSiblings: batch.notes.map((n, i) => ({
        slot: i + 1,
        commitmentPrefix: `0x${n.commitment.slice(0, 12)}...`,
        pedersenPrefix: `0x${n.pedersenCommitment.slice(0, 12)}...`,
        recipient: "REDACTED",
        amount: "REDACTED",
        blindingScalar: "REDACTED",
      })),
    };
    return { ...base, receiptDigest: computeReceiptDigest(base) };
  }

  const target = batch.notes.find((n) => n.noteId === noteId);
  if (!target) throw new Error(`Note not found: ${noteId}`);
  const merkleProof = getMerkleProof(batch.merkleTree, target.leafIndex);

  const base: Omit<SelectiveDisclosureReceipt, "receiptDigest"> = {
    version: "SHIELDVAULT_AUDIT_V2",
    receiptId,
    batchId: batch.batchId,
    scope: "SINGLE_RECIPIENT",
    merkleRoot: batch.merkleTree.root,
    associationSetRoot: batch.associationSetRoot,
    issuedAtIso: new Date().toISOString(),
    viewingKeyHash,
    disclosedNoteId: target.noteId,
    disclosedRecipientLabel: target.label,
    disclosedPayAddress: target.payAddress,
    disclosedAmountMicro: target.amountMicro.toString(),
    disclosedCommitment: target.commitment,
    disclosedPedersenCommitment: target.pedersenCommitment,
    disclosedBlindingScalarHex: target.blindingScalarHex,
    batchTotalBudgetMicro: batch.totalBudgetMicro.toString(),
    batchPedersenCommitments,
    batchBalanceProof: batch.balanceProof,
    merkleProof,
    redactedSiblings: batch.notes
      .filter((n) => n.noteId !== target.noteId)
      .map((n, i) => ({
        slot: i + 1,
        commitmentPrefix: `0x${n.commitment.slice(0, 12)}...`,
        pedersenPrefix: `0x${n.pedersenCommitment.slice(0, 12)}...`,
        recipient: "REDACTED",
        amount: "REDACTED",
        blindingScalar: "REDACTED",
      })),
  };

  return { ...base, receiptDigest: computeReceiptDigest(base) };
}

export function verifySelectiveDisclosureReceipt(
  receipt: SelectiveDisclosureReceipt,
  publishedMerkleRoot: string
): ReceiptVerificationResult {
  const checks: Array<{ name: string; passed: boolean; detail: string }> = [];

  // Check 1: Merkle root match
  const rootMatches = receipt.merkleRoot === publishedMerkleRoot;
  checks.push({
    name: "1. Published Pool Merkle Root Match",
    passed: rootMatches,
    detail: rootMatches
      ? `Matches ${publishedMerkleRoot.slice(0, 16)}...`
      : `Expected ${publishedMerkleRoot.slice(0, 16)}..., got ${receipt.merkleRoot.slice(0, 16)}...`,
  });

  // Check 2: Canonical SHA-256 digest
  const { receiptDigest, ...rest } = receipt;
  const recomputedDigest = computeReceiptDigest(rest);
  const digestValid = recomputedDigest === receiptDigest;
  checks.push({
    name: "2. Canonical Receipt Digest Integrity",
    passed: digestValid,
    detail: digestValid
      ? `SHA-256 digest intact (${receiptDigest.slice(0, 16)}...)`
      : `Digest mismatch! Payload was modified after viewing-key issuance.`,
  });

  // Check 3: Merkle inclusion proof OR aggregate redaction check
  let proofValid = true;
  if (receipt.scope === "SINGLE_RECIPIENT") {
    proofValid = Boolean(
      receipt.disclosedCommitment &&
        verifyMerkleProof(
          receipt.disclosedCommitment,
          receipt.merkleProof,
          publishedMerkleRoot
        )
    );
    checks.push({
      name: "3. Merkle Inclusion Proof Verification",
      passed: proofValid,
      detail: proofValid
        ? `Commitment verified in ${receipt.merkleProof.length} hash steps with 0 sibling leaks.`
        : "Inclusion proof failed — note commitment is not authentic for this root.",
    });
  } else {
    proofValid = receipt.redactedSiblings.every(
      (s) => s.amount === "REDACTED" && s.recipient === "REDACTED" && s.blindingScalar === "REDACTED"
    );
    checks.push({
      name: "3. Aggregate Total Redaction Check",
      passed: proofValid,
      detail: `All ${receipt.redactedSiblings.length} individual recipients & blinding factors remain REDACTED.`,
    });
  }

  // Check 4: Real secp256k1 Pedersen Opening (v*G + r*H == C)
  let pedersenOpeningValid = true;
  if (receipt.scope === "SINGLE_RECIPIENT") {
    try {
      const amount = BigInt(receipt.disclosedAmountMicro);
      pedersenOpeningValid = Boolean(
        receipt.disclosedPedersenCommitment &&
          receipt.disclosedBlindingScalarHex &&
          verifyPedersenOpening(
            amount,
            receipt.disclosedBlindingScalarHex,
            receipt.disclosedPedersenCommitment
          )
      );
    } catch {
      pedersenOpeningValid = false;
    }
    checks.push({
      name: "4. secp256k1 Pedersen Opening (v·G + r·H == C)",
      passed: pedersenOpeningValid,
      detail: pedersenOpeningValid
        ? `Exact elliptic-curve opening verified on C = 0x${receipt.disclosedPedersenCommitment?.slice(0, 12)}...`
        : "ELLIPTIC-CURVE FORGERY: Claimed amount does NOT open Pedersen commitment C_i!",
    });
  } else {
    let matchesBatchTotal = false;
    try {
      matchesBatchTotal =
        BigInt(receipt.disclosedAmountMicro) === BigInt(receipt.batchTotalBudgetMicro);
    } catch {
      matchesBatchTotal = false;
    }
    pedersenOpeningValid = matchesBatchTotal;
    checks.push({
      name: "4. Aggregate Total Commitment Binding",
      passed: matchesBatchTotal,
      detail: matchesBatchTotal
        ? `Disclosed total matches homomorphic conservation target (${formatMicroToUsdt(BigInt(receipt.batchTotalBudgetMicro))}).`
        : "Disclosed total does NOT match batch Pedersen conservation target!",
    });
  }

  // Check 5: Homomorphic Schnorr Balance Conservation NIZK (z*H == A + c*E)
  const batchTotalForCheck =
    receipt.scope === "BATCH_TOTAL"
      ? BigInt(receipt.disclosedAmountMicro)
      : BigInt(receipt.batchTotalBudgetMicro);
  const nizk = verifyBalanceConservation(
    receipt.batchPedersenCommitments,
    batchTotalForCheck,
    publishedMerkleRoot,
    receipt.batchBalanceProof
  );
  checks.push({
    name: "5. Homomorphic Balance NIZK (z·H == A + c·E)",
    passed: nizk.valid,
    detail: nizk.valid
      ? `Verified in ${nizk.verifyMs.toFixed(2)} ms across ${receipt.batchPedersenCommitments.length} opaque EC points (0 sibling salaries leaked).`
      : nizk.reason,
  });

  if (!rootMatches) {
    return {
      verified: false,
      code: "MERKLE_ROOT_MISMATCH",
      summary: "VERIFICATION FAILED: Receipt does not reference the active BNB pool Merkle root.",
      checks,
    };
  }
  if (!digestValid) {
    return {
      verified: false,
      code: "TAMPER_DETECTED_DIGEST",
      summary:
        !pedersenOpeningValid || !nizk.valid
          ? "DOUBLE FORGERY CAUGHT: Both SHA-256 receipt digest AND secp256k1 elliptic-curve proof FAILED!"
          : "TAMPER DETECTED: Receipt payload was altered after viewing-key signing.",
      checks,
    };
  }
  if (!proofValid) {
    return {
      verified: false,
      code: "TAMPER_DETECTED_MERKLE_PROOF",
      summary: "TAMPER DETECTED: Merkle inclusion proof failed against the pool root.",
      checks,
    };
  }
  if (!pedersenOpeningValid) {
    return {
      verified: false,
      code: "TAMPER_DETECTED_PEDERSEN_OPENING",
      summary: "TAMPER DETECTED: Claimed amount failed secp256k1 Pedersen opening v·G + r·H == C.",
      checks,
    };
  }
  if (!nizk.valid) {
    return {
      verified: false,
      code: "TAMPER_DETECTED_BALANCE_NIZK",
      summary: "TAMPER DETECTED: Homomorphic Schnorr balance proof z·H == A + c·E failed.",
      checks,
    };
  }

  return {
    verified: true,
    code: "VERIFIED",
    summary:
      receipt.scope === "SINGLE_RECIPIENT"
        ? `AUDITOR VERIFIED (5/5): Confirmed payout for ${receipt.disclosedRecipientLabel} via secp256k1 Pedersen opening & Schnorr NIZK while keeping ${receipt.redactedSiblings.length} sibling notes REDACTED.`
        : `AUDITOR VERIFIED (5/5): Confirmed aggregate batch total via secp256k1 Schnorr NIZK while keeping all ${receipt.redactedSiblings.length} recipients REDACTED.`,
    checks,
  };
}

export function buildPublicObserverView(batch: ShieldedBatch): PublicObserverView {
  return {
    network: "BNB Smart Chain Testnet (Chain ID 97)",
    txHashPreview: batch.txHashPreview,
    poolId: batch.poolId,
    merkleRoot: `0x${batch.merkleTree.root}`,
    associationSetRoot: `0x${batch.associationSetRoot}`,
    leafCount: batch.notes.length,
    commitments: batch.notes.map((n) => `0x${n.commitment}`),
    pedersenCommitments: batch.notes.map((n) => `0x${n.pedersenCommitment}`),
    balanceProofStatus: batch.balanceVerification.valid
      ? `VERIFIED (secp256k1 Schnorr NIZK · ${batch.balanceVerification.verifyMs.toFixed(2)} ms)`
      : "FAILED",
    balanceProofHash: `0x${batch.balanceProof.proofHash}`,
    spentNullifiers: batch.spentNullifiers.map((nf) => `0x${nf}`),
    exposedAmounts: "HIDDEN (0 leaked)",
    exposedRecipients: "HIDDEN (0 leaked)",
  };
}

export interface PresetScenario {
  id: string;
  label: string;
  budgetUsdt: string;
  recipients: RecipientDraft[];
}

export function getPresetScenarios(): PresetScenario[] {
  return [
    {
      id: "dao-payroll",
      label: "Global DAO Payroll (25,000 USDT)",
      budgetUsdt: "25000",
      recipients: [
        {
          id: "r1",
          label: "Elena Park",
          role: "Core Protocol Lead",
          amountUsdt: "8500",
          payAddress: encodePayAddress("Elena Park"),
        },
        {
          id: "r2",
          label: "Marcus Chen",
          role: "ZK Circuit Engineer",
          amountUsdt: "7250",
          payAddress: encodePayAddress("Marcus Chen"),
        },
        {
          id: "r3",
          label: "Sora Tanaka",
          role: "Security Auditor",
          amountUsdt: "5400",
          payAddress: encodePayAddress("Sora Tanaka"),
        },
        {
          id: "r4",
          label: "Devon Brooks",
          role: "Design Systems",
          amountUsdt: "3350",
          payAddress: encodePayAddress("Devon Brooks"),
        },
      ],
    },
    {
      id: "bug-bounty",
      label: "Bug Bounty Payout (8,500 USDT)",
      budgetUsdt: "8500",
      recipients: [
        {
          id: "b1",
          label: "Whitehat Nova",
          role: "Critical Severity",
          amountUsdt: "5000",
          payAddress: encodePayAddress("Whitehat Nova"),
        },
        {
          id: "b2",
          label: "Audit Collective",
          role: "Medium Severity",
          amountUsdt: "2250",
          payAddress: encodePayAddress("Audit Collective"),
        },
        {
          id: "b3",
          label: "Fuzz Research",
          role: "Low Severity",
          amountUsdt: "1000",
          payAddress: encodePayAddress("Fuzz Research"),
        },
      ],
    },
    {
      id: "creator-split",
      label: "Creator Treasury Split (12,000 USDT)",
      budgetUsdt: "12000",
      recipients: [
        {
          id: "c1",
          label: "Studio Mina",
          role: "Lead Illustrator",
          amountUsdt: "4800",
          payAddress: encodePayAddress("Studio Mina"),
        },
        {
          id: "c2",
          label: "Kaito Audio",
          role: "Composer",
          amountUsdt: "3600",
          payAddress: encodePayAddress("Kaito Audio"),
        },
        {
          id: "c3",
          label: "Atlas Ops",
          role: "Infrastructure",
          amountUsdt: "2900",
          payAddress: encodePayAddress("Atlas Ops"),
        },
      ],
    },
  ];
}
