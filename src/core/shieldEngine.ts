/**
 * ShieldVault BNB v4.0 — Forgery-Proof Confidential Payroll Engine.
 *
 * Security invariants enforced by real cryptography (zero mocks, zero fake TX hashes):
 * - CSPRNG-backed keys, nonces, and Pedersen blinding scalars by default.
 * - Full Anoma ARM Rust-WASM v2.0.0 lifecycle:
 *     Resource.create() -> commitment() / nullifier() -> Ciphertext.encrypt()
 *     ActionTree -> AuthoritySigningKey.authorize() -> AuthorityVerifyingKey.verify()
 * - Zero-leak leaf commitment binding:
 *     SHIELD_LEAF_V4 = sha256("SHIELD_LEAF_V4|" + armCommitment + "|" + pedersenCommitment + "|" + ciphertextHash + "|" + poolId)
 *     (ZERO plaintext payAddress, label, or amount in leaf preimage!)
 * - Real 64-bit Chaum-Pedersen 1-of-2 OR Range Proofs on every note (eliminates mod-N wrap inflation).
 * - Homomorphic Schnorr Balance Conservation NIZK: z·H == A + c·(sum(C_i) - V_total·G).
 * - Forgery-Proof 7/7 Selective-Disclosure Auditor:
 *     ARM-signed receipt + full Merkle recomputation over opaque publicLeafTuples +
 *     ARM Resource decode binding + Pedersen opening + ALL 64-bit range proofs + Schnorr NIZK.
 */

import type { EncodedResource } from "@anomaorg/arm-bindings";
import type { UserKeyring } from "@anomaorg/anoma-app-sdk";
import {
  ANOMA_FORWARDER_REF,
  BSC_TESTNET_USDT,
  authorizeAndVerifyArmAction,
  buildAnomaParametersPreview,
  bytesToHex,
  createArmShieldedNote,
  createRandomUserKeyring,
  deriveDeterministicTestKeyring,
  generateOfficialPayAddress,
  hexToBytes,
  isAnomaWasmReady,
  isOfficialPayAddressValid,
  signAuditReceiptWithArm,
  verifyAuditReceiptWithArm,
  verifyEncodedArmResource,
  type AnomaParametersPreview,
  type ArmActionAuthResult,
} from "./anomaAdapter";
import { sha256, sha256Bytes } from "./sha256";
import {
  MAX_UINT64,
  deriveBlindingScalar,
  generateRandomScalar,
  pedersenCommit,
  proveBalanceConservation,
  proveRange64,
  scalarToHex,
  verifyBalanceConservation,
  verifyPedersenOpening,
  verifyRange64,
  type PedersenBalanceProof,
  type PedersenBalanceVerification,
  type PedersenRangeProof64,
  type RangeProofVerification,
} from "./zkPedersen";

export const MICRO_PER_USDT = 1_000_000n;
export const BSC_USDT_DECIMALS = 18;
export const SHIELD_ENGINE_VERSION = "4.3.0";

export interface RecipientDraft {
  id: string;
  label: string;
  role: string;
  amountUsdt: string;
  payAddress: string;
  // Optional client-local keyring retained in-browser for real ARM Ciphertext decrypt demo
  keyringSeedTag?: string;
}

export interface PublicLeafTuple {
  armCommitment: string;
  pedersenCommitment: string;
  ciphertextHash: string;
}

export interface ShieldedNote {
  noteId: string;
  leafIndex: number;
  label: string;
  role: string;
  isChange: boolean;
  amountMicro: bigint;
  payAddress: string;
  blindingScalarHex: string;
  pedersenCommitment: string;
  rangeProof: PedersenRangeProof64;
  rangeProofContextHex: string;
  rangeVerification: RangeProofVerification;
  // Real ARM Rust-WASM artifacts
  armCommitment: string;
  armNullifier: string;
  armDerivedNonce: string;
  armEncodedResource: EncodedResource;
  armCiphertextHex: string;
  armCiphertextWords: number;
  armCiphertextHash: string;
  recipientEncryptionSkHex: string; // Client wallet secret ONLY (never exposed to public observer!)
  recipientNullifierKeyHex: string; // Client wallet secret ONLY (never exposed to public observer!)
  spendingSecret: string;
  commitment: string; // SHIELD_LEAF_V4 hash binding armCommitment + pedersenCommitment + ciphertextHash + poolId
  nullifier: string; // Pool nullifier derived from commitment + spendingSecret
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
  engineVersion: "4.3.0";
  batchId: string;
  batchSaltHex: string;
  title: string;
  poolId: string;
  cleanSetId: string;
  createdAtIso: string;
  localExecutionRef: string; // Clearly labeled local crypto ref (NOT a fabricated BSC TX hash!)
  totalBudgetMicro: bigint;
  allocatedMicro: bigint;
  changeMicro: bigint;
  operatorAuthorityPkHex: string;
  operatorKeyring: UserKeyring; // Client treasury key (kept out of public observer & serialized receipts!)
  notes: ShieldedNote[];
  publicLeafTuples: PublicLeafTuple[];
  merkleTree: MerkleTree;
  cleanSetCommitments: string[];
  associationSetRoot: string;
  sanctionedDepositIndices: number[];
  spentNullifiers: string[];
  rangeProofsHash: string;
  allRangeProofsValid: boolean;
  balanceProof: PedersenBalanceProof;
  balanceVerification: PedersenBalanceVerification;
  armActionAuth: ArmActionAuthResult;
  anomaParametersPreview: AnomaParametersPreview;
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
  localReceiptRef?: string;
  updatedBatch: ShieldedBatch;
}

export type DisclosureScope = "SINGLE_RECIPIENT" | "BATCH_TOTAL";

export interface SelectiveDisclosureReceipt {
  version: "SHIELDVAULT_AUDIT_V4";
  receiptId: string;
  batchId: string;
  poolId: string;
  batchSaltHex: string;
  scope: DisclosureScope;
  merkleRoot: string;
  associationSetRoot: string;
  issuedAtIso: string;
  viewingKeyHash: string;
  // Disclosed recipient fields (null in BATCH_TOTAL mode)
  disclosedNoteId: string | null;
  disclosedLeafIndex: number | null;
  disclosedRecipientLabel: string | null;
  disclosedAmountMicro: string;
  disclosedCommitment: string | null;
  disclosedArmCommitment: string | null;
  disclosedArmResource: EncodedResource | null;
  disclosedPedersenCommitment: string | null;
  disclosedBlindingScalarHex: string | null;
  disclosedRangeProofContextHex: string | null;
  // Public opaque batch bindings (ZERO sibling salaries, labels, or blinding scalars!)
  batchTotalBudgetMicro: string;
  publicLeafTuples: PublicLeafTuple[];
  batchPedersenCommitments: string[];
  batchRangeProofs: PedersenRangeProof64[];
  batchRangeContextsHex: string[];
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
  // Real ARM Rust-WASM Authority signature (NO unkeyed SHA-256 forgery!)
  signatureDomain: string;
  signerAuthorityPkHex: string;
  signatureHex: string;
}

export interface ReceiptVerificationResult {
  verified: boolean;
  code:
    | "VERIFIED"
    | "MERKLE_ROOT_MISMATCH"
    | "TAMPER_DETECTED_SIGNATURE"
    | "TAMPER_DETECTED_LEAF_BINDING"
    | "TAMPER_DETECTED_MERKLE_PROOF"
    | "TAMPER_DETECTED_PEDERSEN_OPENING"
    | "TAMPER_DETECTED_RANGE_PROOF"
    | "TAMPER_DETECTED_BALANCE_NIZK";
  summary: string;
  checks: Array<{ name: string; passed: boolean; detail: string }>;
}

export interface PublicObserverView {
  network: string;
  executionMode: string;
  localExecutionRef: string;
  poolId: string;
  merkleRoot: string;
  associationSetRoot: string;
  leafCount: number;
  commitments: string[];
  armCommitments: string[];
  pedersenCommitments: string[];
  rangeProofStatus: string;
  rangeProofsHash: string;
  balanceProofStatus: string;
  balanceProofHash: string;
  armActionTreeRoot: string;
  armActionVerified: boolean;
  spentNullifiers: string[];
  exposedAmounts: "HIDDEN (0 leaked)";
  exposedRecipients: "HIDDEN (0 leaked)";
}

export function encodePayAddress(deterministicTestSeed?: string): string {
  return generateOfficialPayAddress(deterministicTestSeed).payAddress;
}

export function validatePayAddress(addr: string): boolean {
  return isOfficialPayAddressValid(addr);
}

export function parseUsdtToMicro(input: string): bigint {
  const cleaned = input.replace(/,/g, "").trim();
  if (!/^\d+(\.\d{1,6})?$/.test(cleaned)) {
    throw new Error(`Invalid USDT amount: "${input}" (max 6 decimals)`);
  }
  const [wholePart, fracPart = ""] = cleaned.split(".");
  const paddedFrac = fracPart.padEnd(6, "0");
  const val = BigInt(wholePart) * MICRO_PER_USDT + BigInt(paddedFrac);
  if (val > MAX_UINT64) {
    throw new Error("Amount exceeds uint64 micro-USDT bound.");
  }
  return val;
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
  // Exact 64-byte raw binary SHA-256 concatenation matching Solidity sha256(abi.encodePacked(left, right))
  const leftBytes = hexToBytes(left);
  const rightBytes = hexToBytes(right);
  if (leftBytes.length !== 32 || rightBytes.length !== 32) {
    throw new Error(`Merkle node inputs must be 32-byte hex digests (got ${leftBytes.length}, ${rightBytes.length}).`);
  }
  const combined = new Uint8Array(64);
  combined.set(leftBytes, 0);
  combined.set(rightBytes, 32);
  return sha256Bytes(combined);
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
 * Zero-leak v4.0 leaf binding: binds ONLY opaque cryptographic artifacts!
 * Zero plaintext payAddress, zero label, zero amount in the leaf preimage.
 */
export function computeLeafV4(
  armCommitmentHex: string,
  pedersenCommitmentHex: string,
  ciphertextHashHex: string,
  poolId: string
): string {
  return sha256(
    `SHIELD_LEAF_V4|${armCommitmentHex.toLowerCase()}|${pedersenCommitmentHex.toLowerCase()}|${ciphertextHashHex.toLowerCase()}|${poolId}`
  );
}

export function computeNullifier(commitment: string, spendingSecret: string): string {
  return sha256(`SHIELD_NULLIFIER_V4|${commitment}|${spendingSecret}`);
}

const UINT256_MAX = (1n << 256n) - 1n;

/**
 * Losslessly scales internal 6-decimal micro-USDT units up to BEP-20 token units
 * (e.g., 18-decimal BSC Mainnet USDT: 0x55d398326f99059ff775485246999027b3197955).
 */
export function scaleMicroToTokenUnits(amountMicro: bigint, tokenDecimals: number): bigint {
  if (amountMicro < 0n) {
    throw new Error(`amountMicro must be non-negative (got ${amountMicro}).`);
  }
  if (!Number.isInteger(tokenDecimals) || tokenDecimals < 6 || tokenDecimals > 18) {
    throw new Error(`Unsupported tokenDecimals: ${tokenDecimals} (expected integer in [6, 18]).`);
  }
  return amountMicro * 10n ** BigInt(tokenDecimals - 6);
}

/**
 * Losslessly converts raw BEP-20 token units back to internal 6-decimal micro-USDT units.
 * Rejects fractional sub-micro dust (< 10^(decimals-6)) and uint64 overflow.
 */
export function scaleTokenUnitsToMicro(rawUnits: bigint, tokenDecimals: number): bigint {
  if (rawUnits < 0n) {
    throw new Error(`rawUnits must be non-negative (got ${rawUnits}).`);
  }
  if (!Number.isInteger(tokenDecimals) || tokenDecimals < 6 || tokenDecimals > 18) {
    throw new Error(`Unsupported tokenDecimals: ${tokenDecimals} (expected integer in [6, 18]).`);
  }
  const factor = 10n ** BigInt(tokenDecimals - 6);
  if (rawUnits % factor !== 0n) {
    throw new Error(
      `Sub-micro fractional dust rejected: ${rawUnits} is not divisible by ${factor} (decimals=${tokenDecimals}).`
    );
  }
  const micro = rawUnits / factor;
  if (micro > MAX_UINT64) {
    throw new Error(`Scaled amount ${micro} exceeds uint64 micro-USDT range-proof bound.`);
  }
  return micro;
}

function strip0x(hex: string): string {
  return hex.startsWith("0x") || hex.startsWith("0X") ? hex.slice(2) : hex;
}

function uint256ToBeBytes32(value: bigint): Uint8Array {
  if (value < 0n || value > UINT256_MAX) {
    throw new Error(`uint256 out of range: ${value}`);
  }
  const hex = value.toString(16).padStart(64, "0");
  return hexToBytes(hex);
}

/**
 * Computes the exact byte-for-byte on-chain leaf digest used by ShieldVaultPool.sol:
 *   boundLeaf = sha256(abi.encodePacked(noteCommitment, claimAuthority, amount, sha256(abi.encodePacked(nullifier))))
 * Packing layout: 32B noteCommitment + 20B claimAuthority + 32B big-endian uint256 amount + 32B nullifierHash = 116B.
 */
export function computeOnchainBoundLeaf(
  noteCommitmentHex: string,
  claimAuthorityAddress: string,
  onchainAmount: bigint,
  nullifierHex: string
): string {
  const noteBytes = hexToBytes(strip0x(noteCommitmentHex));
  if (noteBytes.length !== 32) {
    throw new Error(`noteCommitment must be 32 bytes (got ${noteBytes.length}).`);
  }
  const addrClean = strip0x(claimAuthorityAddress);
  if (!/^[0-9a-fA-F]{40}$/.test(addrClean)) {
    throw new Error(`claimAuthorityAddress must be a 20-byte hex address: ${claimAuthorityAddress}`);
  }
  const addrBytes = hexToBytes(addrClean);
  const amtBytes = uint256ToBeBytes32(onchainAmount);
  const nfBytes = hexToBytes(strip0x(nullifierHex));
  if (nfBytes.length !== 32) {
    throw new Error(`nullifier must be 32 bytes (got ${nfBytes.length}).`);
  }
  const nfHashBytes = hexToBytes(sha256Bytes(nfBytes));

  const packed = new Uint8Array(116);
  packed.set(noteBytes, 0);
  packed.set(addrBytes, 32);
  packed.set(amtBytes, 52);
  packed.set(nfHashBytes, 84);
  return sha256Bytes(packed);
}

export interface OnchainNoteBundleItem {
  leafIndex: number;
  noteId: string;
  label: string;
  noteCommitment: `0x${string}`;
  nullifier: `0x${string}`;
  claimAuthority: `0x${string}`;
  onchainAmount: bigint;
  boundLeaf: `0x${string}`;
  merkleProof: `0x${string}`[];
  assocProof: `0x${string}`[];
  assocIndex: number;
}

export interface OnchainDepositBundle {
  tokenDecimals: number;
  totalOnchainAmount: bigint;
  leaves: `0x${string}`[];
  merkleRoot: `0x${string}`;
  associationSetRoot: `0x${string}`;
  balanceProofHash: `0x${string}`;
  rangeProofsHash: `0x${string}`;
  armActionTreeRoot: `0x${string}`;
  onchainMerkleTree: MerkleTree;
  onchainAssociationTree: MerkleTree;
  claimItems: OnchainNoteBundleItem[];
}

/**
 * Bridges a real ShieldedBatch (ARM Resources, 64-bit Range Proofs, Schnorr Balance NIZK)
 * directly to ShieldVaultPool.sol depositBatch() and claimShieldedNote() inputs.
 */
export function buildOnchainDepositBundle(
  batch: ShieldedBatch,
  claimAuthorities: string[],
  tokenDecimals: number = BSC_USDT_DECIMALS
): OnchainDepositBundle {
  if (claimAuthorities.length !== batch.notes.length) {
    throw new Error(
      `claimAuthorities length (${claimAuthorities.length}) must match batch.notes length (${batch.notes.length}).`
    );
  }
  if (batch.notes.length === 0) {
    throw new Error("Batch has no notes to bind.");
  }

  const totalOnchainAmount = scaleMicroToTokenUnits(batch.totalBudgetMicro, tokenDecimals);
  const rawBoundLeaves: string[] = [];
  const rawCleanLeaves: string[] = [];
  const cleanIdxByNoteIdx = new Map<number, number>();
  const onchainAmounts: bigint[] = [];

  batch.notes.forEach((note, i) => {
    const onchainAmount = scaleMicroToTokenUnits(note.amountMicro, tokenDecimals);
    const bound = computeOnchainBoundLeaf(
      note.commitment,
      claimAuthorities[i],
      onchainAmount,
      note.nullifier
    );
    onchainAmounts.push(onchainAmount);
    rawBoundLeaves.push(bound);
    if (!batch.sanctionedDepositIndices.includes(note.depositIndex)) {
      cleanIdxByNoteIdx.set(i, rawCleanLeaves.length);
      rawCleanLeaves.push(bound);
    }
  });

  const onchainMerkleTree = buildMerkleTree(rawBoundLeaves);
  const onchainAssociationTree = buildMerkleTree(rawCleanLeaves);

  const claimItems: OnchainNoteBundleItem[] = batch.notes.map((note, i) => {
    const merkleProof = getMerkleProof(onchainMerkleTree, i).map(
      (step) => `0x${step.sibling}` as `0x${string}`
    );
    const assocIndex = cleanIdxByNoteIdx.get(i) ?? -1;
    const assocProof =
      assocIndex >= 0
        ? getMerkleProof(onchainAssociationTree, assocIndex).map(
            (step) => `0x${step.sibling}` as `0x${string}`
          )
        : [];
    return {
      leafIndex: i,
      noteId: note.noteId,
      label: note.label,
      noteCommitment: `0x${strip0x(note.commitment)}` as `0x${string}`,
      nullifier: `0x${strip0x(note.nullifier)}` as `0x${string}`,
      claimAuthority: claimAuthorities[i] as `0x${string}`,
      onchainAmount: onchainAmounts[i],
      boundLeaf: `0x${rawBoundLeaves[i]}` as `0x${string}`,
      merkleProof,
      assocProof,
      assocIndex,
    };
  });

  return {
    tokenDecimals,
    totalOnchainAmount,
    leaves: rawBoundLeaves.map((l) => `0x${l}` as `0x${string}`),
    merkleRoot: `0x${onchainMerkleTree.root}` as `0x${string}`,
    associationSetRoot: `0x${onchainAssociationTree.root}` as `0x${string}`,
    balanceProofHash: `0x${strip0x(batch.balanceProof.proofHash)}` as `0x${string}`,
    rangeProofsHash: `0x${strip0x(batch.rangeProofsHash)}` as `0x${string}`,
    armActionTreeRoot: `0x${strip0x(batch.armActionAuth.actionTreeRootHex)}` as `0x${string}`,
    onchainMerkleTree,
    onchainAssociationTree,
    claimItems,
  };
}

function randomHex32(): string {
  if (typeof globalThis.crypto === "undefined" || typeof globalThis.crypto.getRandomValues !== "function") {
    throw new Error("CSPRNG (crypto.getRandomValues) is unavailable.");
  }
  const bytes = new Uint8Array(32);
  globalThis.crypto.getRandomValues(bytes);
  return bytesToHex(bytes);
}

function computeRangeContextHex(poolId: string, batchSaltHex: string, leafIndex: number): string {
  return sha256(`RANGE_CTX_V4|${poolId}|${batchSaltHex}|${leafIndex}`);
}

export function createShieldedBatch(params: {
  title: string;
  totalBudgetMicro: bigint;
  recipients: Array<{
    label: string;
    role: string;
    amountMicro: bigint;
    payAddress: string;
    keyring?: UserKeyring;
    keyringSeedTag?: string;
  }>;
  poolId?: string;
  cleanSetId?: string;
  sanctionedDepositIndices?: number[];
  /** ONLY for reproducible oracle/test fixtures — defaults to pure CSPRNG! */
  deterministicSeed?: string;
  operatorKeyring?: UserKeyring;
}): ShieldedBatch {
  if (!isAnomaWasmReady()) {
    throw new Error("Anoma ARM Rust-WASM must be initialized before creating a v4.0 shielded batch.");
  }

  const {
    title,
    totalBudgetMicro,
    recipients,
    poolId = "BNB97-SHIELD-POOL-V4",
    cleanSetId = "ASP-BNB-CLEAN-2026-Q4",
    sanctionedDepositIndices = [],
    deterministicSeed,
  } = params;

  if (totalBudgetMicro <= 0n || totalBudgetMicro > MAX_UINT64) {
    throw new Error("Total budget must be in (0, 2^64 - 1] micro-USDT.");
  }
  if (recipients.length === 0) {
    throw new Error("At least one recipient is required.");
  }

  let allocatedMicro = 0n;
  for (const r of recipients) {
    if (r.amountMicro <= 0n || r.amountMicro > MAX_UINT64) {
      throw new Error(`Recipient "${r.label}" amount must be in (0, 2^64 - 1].`);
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

  const batchSaltHex =
    deterministicSeed !== undefined
      ? sha256(`BATCH_SALT_V4|${deterministicSeed}`)
      : randomHex32();

  const operatorKr =
    params.operatorKeyring ??
    (deterministicSeed !== undefined
      ? deriveDeterministicTestKeyring(`operator:${deterministicSeed}`)
      : createRandomUserKeyring());

  const changeMicro = totalBudgetMicro - allocatedMicro;
  const notes: ShieldedNote[] = [];
  const blindingScalars: bigint[] = [];
  const publicLeafTuples: PublicLeafTuple[] = [];

  const buildNote = (spec: {
    noteId: string;
    idx: number;
    label: string;
    role: string;
    isChange: boolean;
    amountMicro: bigint;
    payAddress: string;
    recipientKeyring: UserKeyring;
  }) => {
    const blindingScalar =
      deterministicSeed !== undefined
        ? deriveBlindingScalar(`V4|${deterministicSeed}|${spec.idx}|${poolId}`)
        : generateRandomScalar();

    const detNonce =
      deterministicSeed !== undefined
        ? sha256(`ARM_NONCE_V4|${deterministicSeed}|${spec.idx}`)
        : undefined;

    const armNote = createArmShieldedNote({
      quantityMicro: spec.amountMicro,
      recipientKeyring: spec.recipientKeyring,
      senderKeyring: operatorKr,
      memoPayload: {
        noteId: spec.noteId,
        label: spec.label,
        role: spec.role,
        poolId,
        blindingScalarHex: scalarToHex(blindingScalar),
      },
      outputIndex: spec.idx,
      forwarderAddress: ANOMA_FORWARDER_REF,
      tokenAddress: BSC_TESTNET_USDT,
      deterministicNonceHex: detNonce,
    });

    const pedersen = pedersenCommit(spec.amountMicro, blindingScalar);
    const rangeCtxHex = computeRangeContextHex(poolId, batchSaltHex, spec.idx);
    const rangeProof = proveRange64(
      spec.amountMicro,
      blindingScalar,
      rangeCtxHex,
      deterministicSeed !== undefined ? `${deterministicSeed}|range|${spec.idx}` : undefined
    );
    const rangeVerification = verifyRange64(pedersen.compressedHex, rangeProof, rangeCtxHex);

    const spendingSecret =
      deterministicSeed !== undefined
        ? sha256(`SPEND_SECRET_V4|${deterministicSeed}|${spec.idx}`)
        : randomHex32();

    const commitment = computeLeafV4(
      armNote.armCommitmentHex,
      pedersen.compressedHex,
      armNote.ciphertextHashHex,
      poolId
    );
    const nullifier = computeNullifier(commitment, spendingSecret);

    blindingScalars.push(blindingScalar);
    publicLeafTuples.push({
      armCommitment: armNote.armCommitmentHex,
      pedersenCommitment: pedersen.compressedHex,
      ciphertextHash: armNote.ciphertextHashHex,
    });

    notes.push({
      noteId: spec.noteId,
      leafIndex: spec.idx,
      label: spec.label,
      role: spec.role,
      isChange: spec.isChange,
      amountMicro: spec.amountMicro,
      payAddress: spec.payAddress,
      blindingScalarHex: scalarToHex(blindingScalar),
      pedersenCommitment: pedersen.compressedHex,
      rangeProof,
      rangeProofContextHex: rangeCtxHex,
      rangeVerification,
      armCommitment: armNote.armCommitmentHex,
      armNullifier: armNote.armNullifierHex,
      armDerivedNonce: armNote.derivedNonceHex,
      armEncodedResource: armNote.encodedResource,
      armCiphertextHex: armNote.ciphertextHex,
      armCiphertextWords: armNote.ciphertextWords,
      armCiphertextHash: armNote.ciphertextHashHex,
      recipientEncryptionSkHex: armNote.recipientEncryptionSkHex,
      recipientNullifierKeyHex: armNote.recipientNullifierKeyHex,
      spendingSecret,
      commitment,
      nullifier,
      depositIndex: spec.idx,
    });
  };

  recipients.forEach((r, idx) => {
    const recKr =
      r.keyring ??
      (r.keyringSeedTag
        ? deriveDeterministicTestKeyring(r.keyringSeedTag)
        : deterministicSeed !== undefined
          ? deriveDeterministicTestKeyring(`recipient:${deterministicSeed}:${idx}`)
          : createRandomUserKeyring());

    buildNote({
      noteId: `note-${idx + 1}`,
      idx,
      label: r.label,
      role: r.role,
      isChange: false,
      amountMicro: r.amountMicro,
      payAddress: r.payAddress,
      recipientKeyring: recKr,
    });
  });

  if (changeMicro > 0n) {
    const idx = notes.length;
    const changeWallet =
      deterministicSeed !== undefined
        ? generateOfficialPayAddress(`change:${deterministicSeed}`)
        : generateOfficialPayAddress(undefined);
    buildNote({
      noteId: "note-change",
      idx,
      label: "Treasury Change Note",
      role: "Shielded Reserve",
      isChange: true,
      amountMicro: changeMicro,
      payAddress: changeWallet.payAddress,
      recipientKeyring: changeWallet.keyring,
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
  const batchId = `BATCH-${sha256(`${title}|${merkleTree.root}|${batchSaltHex}`).slice(0, 8).toUpperCase()}`;
  const localExecutionRef = `LOCAL-${sha256(`LOCAL_REF_V4|${batchId}|${merkleTree.root}`).slice(0, 16).toUpperCase()}`;

  const rangeProofsHash = sha256(
    `RANGE_BUNDLE_V4|${notes.map((n) => n.rangeProof.proofHash).join("|")}`
  );
  const allRangeProofsValid = notes.every((n) => n.rangeVerification.valid);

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

  // Authentic ARM Rust-WASM ActionTree + TokenTransferAuthorization + AuthorityVerifyingKey.verify()
  const armActionAuth = authorizeAndVerifyArmAction(
    notes.map((n) => n.armNullifier),
    notes.map((n) => n.armCommitment),
    operatorKr
  );
  const anomaParametersPreview = buildAnomaParametersPreview(
    notes.map((n) => n.armNullifier),
    notes.map((n) => n.armCommitment),
    armActionAuth
  );

  return {
    engineVersion: "4.3.0",
    batchId,
    batchSaltHex,
    title,
    poolId,
    cleanSetId,
    createdAtIso: new Date().toISOString(),
    localExecutionRef,
    totalBudgetMicro,
    allocatedMicro,
    changeMicro,
    operatorAuthorityPkHex: armActionAuth.signerAuthorityPkHex,
    operatorKeyring: operatorKr,
    notes,
    publicLeafTuples,
    merkleTree,
    cleanSetCommitments,
    associationSetRoot,
    sanctionedDepositIndices: [...sanctionedDepositIndices],
    spentNullifiers: [],
    rangeProofsHash,
    allRangeProofsValid,
    balanceProof,
    balanceVerification,
    armActionAuth,
    anomaParametersPreview,
  };
}

export function generateAssociationProof(
  batch: ShieldedBatch,
  noteId: string,
  overrideSanctionedIndices?: number[]
): AssociationProof {
  const note = batch.notes.find((n) => n.noteId === noteId);
  if (!note) throw new Error(`Note not found: ${noteId}`);
  const sanctioned = overrideSanctionedIndices ?? batch.sanctionedDepositIndices;
  const isClean = !sanctioned.includes(note.depositIndex);
  const activeCleanCommitments = batch.notes
    .filter((n) => !sanctioned.includes(n.depositIndex))
    .map((n) => n.commitment);
  const assocRoot = buildMerkleTree(activeCleanCommitments).root;
  const status = isClean ? "CLEAN_PROVENANCE_VERIFIED" : "SANCTIONED_DEPOSIT_REJECTED";
  const reason = isClean
    ? `Deposit #${note.depositIndex} is included in clean association set ${batch.cleanSetId}.`
    : `Deposit #${note.depositIndex} is excluded from clean association set ${batch.cleanSetId} and blocked.`;

  return {
    cleanSetId: batch.cleanSetId,
    associationSetRoot: assocRoot,
    noteCommitment: note.commitment,
    depositIndex: note.depositIndex,
    isClean,
    status,
    reason,
    proofHash: sha256(`ASSOC_PROOF_V4|${assocRoot}|${note.commitment}|${status}`),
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
      message: "Spending secret does not match note nullifier preimage.",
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
      message: `Nullifier ${derivedNullifier.slice(0, 14)}... is ALREADY SPENT. Replay blocked deterministically.`,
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

  return {
    ok: true,
    code: "SPEND_CONFIRMED",
    message: `Shielded note claimed locally (nullifier ${derivedNullifier.slice(0, 14)}...). See Anvil E2E tab for real BEP-20 on-chain claim execution.`,
    nullifier: derivedNullifier,
    merkleRoot: batch.merkleTree.root,
    associationSetRoot: assoc.associationSetRoot,
    localReceiptRef: `LOCAL-CLAIM-${sha256(`LOCAL_CLAIM_V4|${derivedNullifier}|${batch.merkleTree.root}`).slice(0, 12).toUpperCase()}`,
    updatedBatch,
  };
}

function serializeReceiptForSigning(
  receipt: Omit<SelectiveDisclosureReceipt, "signatureDomain" | "signerAuthorityPkHex" | "signatureHex">
): string {
  return JSON.stringify({
    version: receipt.version,
    receiptId: receipt.receiptId,
    batchId: receipt.batchId,
    poolId: receipt.poolId,
    batchSaltHex: receipt.batchSaltHex,
    scope: receipt.scope,
    merkleRoot: receipt.merkleRoot,
    associationSetRoot: receipt.associationSetRoot,
    issuedAtIso: receipt.issuedAtIso,
    viewingKeyHash: receipt.viewingKeyHash,
    disclosedNoteId: receipt.disclosedNoteId,
    disclosedLeafIndex: receipt.disclosedLeafIndex,
    disclosedRecipientLabel: receipt.disclosedRecipientLabel,
    disclosedAmountMicro: receipt.disclosedAmountMicro,
    disclosedCommitment: receipt.disclosedCommitment,
    disclosedArmCommitment: receipt.disclosedArmCommitment,
    disclosedArmResource: receipt.disclosedArmResource
      ? {
          ...receipt.disclosedArmResource,
          quantity: receipt.disclosedArmResource.quantity.toString(),
        }
      : null,
    disclosedPedersenCommitment: receipt.disclosedPedersenCommitment,
    disclosedBlindingScalarHex: receipt.disclosedBlindingScalarHex,
    disclosedRangeProofContextHex: receipt.disclosedRangeProofContextHex,
    batchTotalBudgetMicro: receipt.batchTotalBudgetMicro,
    publicLeafTuples: receipt.publicLeafTuples,
    batchPedersenCommitments: receipt.batchPedersenCommitments,
    batchRangeProofHashes: receipt.batchRangeProofs.map((rp) => rp.proofHash),
    batchRangeContextsHex: receipt.batchRangeContextsHex,
    batchBalanceProofHash: receipt.batchBalanceProof.proofHash,
    merkleProof: receipt.merkleProof,
    redactedSiblings: receipt.redactedSiblings,
  });
}

export function issueSelectiveDisclosureReceipt(
  batch: ShieldedBatch,
  noteId: string | null,
  scope: DisclosureScope = "SINGLE_RECIPIENT"
): SelectiveDisclosureReceipt {
  const viewingKeyHash = sha256(`VIEWING_KEY_V4|${batch.batchId}|${scope}|${noteId ?? "ALL"}`);
  const receiptId = `REC-${sha256(`${viewingKeyHash}|${batch.merkleTree.root}`).slice(0, 10).toUpperCase()}`;
  const batchPedersenCommitments = batch.notes.map((n) => n.pedersenCommitment);
  const batchRangeProofs = batch.notes.map((n) => n.rangeProof);
  const batchRangeContextsHex = batch.notes.map((n) => n.rangeProofContextHex);

  let base: Omit<SelectiveDisclosureReceipt, "signatureDomain" | "signerAuthorityPkHex" | "signatureHex">;

  if (scope === "BATCH_TOTAL" || !noteId) {
    base = {
      version: "SHIELDVAULT_AUDIT_V4",
      receiptId,
      batchId: batch.batchId,
      poolId: batch.poolId,
      batchSaltHex: batch.batchSaltHex,
      scope: "BATCH_TOTAL",
      merkleRoot: batch.merkleTree.root,
      associationSetRoot: batch.associationSetRoot,
      issuedAtIso: new Date().toISOString(),
      viewingKeyHash,
      disclosedNoteId: null,
      disclosedLeafIndex: null,
      disclosedRecipientLabel: null,
      disclosedAmountMicro: batch.totalBudgetMicro.toString(),
      disclosedCommitment: null,
      disclosedArmCommitment: null,
      disclosedArmResource: null,
      disclosedPedersenCommitment: null,
      disclosedBlindingScalarHex: null,
      disclosedRangeProofContextHex: null,
      batchTotalBudgetMicro: batch.totalBudgetMicro.toString(),
      publicLeafTuples: batch.publicLeafTuples.map((t) => ({ ...t })),
      batchPedersenCommitments,
      batchRangeProofs,
      batchRangeContextsHex,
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
  } else {
    const target = batch.notes.find((n) => n.noteId === noteId);
    if (!target) throw new Error(`Note not found: ${noteId}`);
    const merkleProof = getMerkleProof(batch.merkleTree, target.leafIndex);

    base = {
      version: "SHIELDVAULT_AUDIT_V4",
      receiptId,
      batchId: batch.batchId,
      poolId: batch.poolId,
      batchSaltHex: batch.batchSaltHex,
      scope: "SINGLE_RECIPIENT",
      merkleRoot: batch.merkleTree.root,
      associationSetRoot: batch.associationSetRoot,
      issuedAtIso: new Date().toISOString(),
      viewingKeyHash,
      disclosedNoteId: target.noteId,
      disclosedLeafIndex: target.leafIndex,
      disclosedRecipientLabel: target.label,
      disclosedAmountMicro: target.amountMicro.toString(),
      disclosedCommitment: target.commitment,
      disclosedArmCommitment: target.armCommitment,
      disclosedArmResource: target.armEncodedResource,
      disclosedPedersenCommitment: target.pedersenCommitment,
      disclosedBlindingScalarHex: target.blindingScalarHex,
      disclosedRangeProofContextHex: target.rangeProofContextHex,
      batchTotalBudgetMicro: batch.totalBudgetMicro.toString(),
      publicLeafTuples: batch.publicLeafTuples.map((t) => ({ ...t })),
      batchPedersenCommitments,
      batchRangeProofs,
      batchRangeContextsHex,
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
  }

  const canonical = serializeReceiptForSigning(base);
  const signed = signAuditReceiptWithArm(canonical, batch.operatorKeyring);
  return {
    ...base,
    signatureDomain: signed.domain,
    signerAuthorityPkHex: signed.signerAuthorityPkHex,
    signatureHex: signed.signatureHex,
  };
}

/**
 * Forgery-Proof 7/7 Selective-Disclosure Auditor.
 * Re-computes EVERY leaf commitment from opaque publicLeafTuples and verifies:
 *   1. Published pool Merkle root match
 *   2. Real ARM Rust-WASM AuthorityVerifyingKey.verify() signature against trusted operator PK
 *   3. Full batch Merkle root recomputation binding ALL batchPedersenCommitments to published root
 *   4. Single-recipient leaf binding + Merkle proof + ARM Resource.decode() commitment/quantity match
 *      (or complete sibling REDACTION in BATCH_TOTAL mode)
 *   5. secp256k1 Pedersen opening v·G + r·H == C_i (or total binding)
 *   6. ALL 64-bit Chaum-Pedersen 1-of-2 OR Range Proofs across every note (blocks mod-N inflation!)
 *   7. Homomorphic Schnorr Balance Conservation z·H == A + c·(sum(C_i) - V_total·G)
 */
export function verifySelectiveDisclosureReceipt(
  receipt: SelectiveDisclosureReceipt,
  publishedMerkleRoot: string,
  expectedOperatorAuthorityPkHex: string
): ReceiptVerificationResult {
  const checks: Array<{ name: string; passed: boolean; detail: string }> = [];

  // Check 1: Published root match
  const rootMatches = receipt.merkleRoot === publishedMerkleRoot;
  checks.push({
    name: "1. Published Pool Merkle Root Match",
    passed: rootMatches,
    detail: rootMatches
      ? `Matches ${publishedMerkleRoot.slice(0, 16)}...`
      : `Expected ${publishedMerkleRoot.slice(0, 16)}..., got ${receipt.merkleRoot.slice(0, 16)}...`,
  });

  // Check 2: Real ARM Rust-WASM Authority signature verification (defeats unkeyed digest forgery!)
  const { signatureDomain: _dom, signerAuthorityPkHex, signatureHex, ...rest } = receipt;
  void _dom;
  const canonical = serializeReceiptForSigning(rest);
  const pkMatches =
    signerAuthorityPkHex.toLowerCase() === expectedOperatorAuthorityPkHex.toLowerCase();
  const sigValid =
    pkMatches && verifyAuditReceiptWithArm(canonical, signatureHex, expectedOperatorAuthorityPkHex);
  checks.push({
    name: "2. ARM AuthorityVerifyingKey.verify() Signature",
    passed: sigValid,
    detail: sigValid
      ? `Verified under ${RECEIPT_SIGNATURE_DOMAIN_LABEL} by operator key ${expectedOperatorAuthorityPkHex.slice(0, 12)}...`
      : !pkMatches
        ? "Signer authority public key does NOT match trusted pool operator!"
        : "ARM cryptographic signature FAILED — payload forged or modified!",
  });

  // Check 3: Full Merkle root recomputation from publicLeafTuples binding EVERY Pedersen point!
  let leafBindingValid = false;
  if (
    receipt.publicLeafTuples.length > 0 &&
    receipt.publicLeafTuples.length === receipt.batchPedersenCommitments.length &&
    receipt.publicLeafTuples.length === receipt.batchRangeProofs.length &&
    receipt.publicLeafTuples.length === receipt.batchRangeContextsHex.length
  ) {
    const recomputedLeaves = receipt.publicLeafTuples.map((t) =>
      computeLeafV4(t.armCommitment, t.pedersenCommitment, t.ciphertextHash, receipt.poolId)
    );
    const recomputedRoot = buildMerkleTree(recomputedLeaves).root;
    const pedersenPointsBound = receipt.publicLeafTuples.every(
      (t, i) => t.pedersenCommitment.toLowerCase() === receipt.batchPedersenCommitments[i].toLowerCase()
    );
    leafBindingValid = recomputedRoot === publishedMerkleRoot && pedersenPointsBound;
  }
  checks.push({
    name: "3. Full-Batch Merkle Leaf-to-Pedersen Binding",
    passed: leafBindingValid,
    detail: leafBindingValid
      ? `Recomputed ${receipt.publicLeafTuples.length} SHIELD_LEAF_V4 leaves -> exact published root match.`
      : "LEAF BINDING FORGERY: batchPedersenCommitments are NOT committed in publishedMerkleRoot!",
  });

  // Check 4: Inclusion proof + ARM Resource binding (SINGLE) OR full redaction (BATCH_TOTAL)
  let inclusionValid = false;
  if (receipt.scope === "SINGLE_RECIPIENT") {
    const idx = receipt.disclosedLeafIndex;
    const tuple = idx !== null && idx >= 0 ? receipt.publicLeafTuples[idx] : undefined;
    const recomputedDisclosedLeaf =
      tuple && receipt.disclosedArmCommitment && receipt.disclosedPedersenCommitment
        ? computeLeafV4(
            receipt.disclosedArmCommitment,
            receipt.disclosedPedersenCommitment,
            tuple.ciphertextHash,
            receipt.poolId
          )
        : null;
    const leafMatches = Boolean(
      recomputedDisclosedLeaf &&
        receipt.disclosedCommitment === recomputedDisclosedLeaf &&
        tuple &&
        tuple.armCommitment.toLowerCase() === receipt.disclosedArmCommitment?.toLowerCase() &&
        tuple.pedersenCommitment.toLowerCase() === receipt.disclosedPedersenCommitment?.toLowerCase()
    );
    const merkleOk = Boolean(
      receipt.disclosedCommitment &&
        verifyMerkleProof(receipt.disclosedCommitment, receipt.merkleProof, publishedMerkleRoot)
    );
    let armResOk = false;
    try {
      armResOk = Boolean(
        receipt.disclosedArmResource &&
          receipt.disclosedArmCommitment &&
          verifyEncodedArmResource(
            receipt.disclosedArmResource,
            receipt.disclosedArmCommitment,
            BigInt(receipt.disclosedAmountMicro)
          )
      );
    } catch {
      armResOk = false;
    }
    inclusionValid = leafMatches && merkleOk && armResOk;
    checks.push({
      name: "4. Merkle Proof + ARM Resource.decode() Binding",
      passed: inclusionValid,
      detail: inclusionValid
        ? `Leaf bound, included in ${receipt.merkleProof.length} steps, and ARM Resource commitment/quantity match.`
        : "SINGLE-RECIPIENT FORGERY: Disclosed commitment, Merkle proof, or ARM Resource mismatch!",
    });
  } else {
    inclusionValid = receipt.redactedSiblings.every(
      (s) => s.amount === "REDACTED" && s.recipient === "REDACTED" && s.blindingScalar === "REDACTED"
    );
    checks.push({
      name: "4. Aggregate Total Redaction Check",
      passed: inclusionValid,
      detail: `All ${receipt.redactedSiblings.length} individual recipients & blinding factors remain REDACTED.`,
    });
  }

  // Check 5: Pedersen opening (SINGLE) or uint64 total binding (BATCH_TOTAL)
  let pedersenOpeningValid = false;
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
      name: "5. secp256k1 Pedersen Opening (v·G + r·H == C)",
      passed: pedersenOpeningValid,
      detail: pedersenOpeningValid
        ? `Exact EC opening verified on C = 0x${receipt.disclosedPedersenCommitment?.slice(0, 12)}...`
        : "ELLIPTIC-CURVE FORGERY: Claimed amount does NOT open Pedersen commitment C_i!",
    });
  } else {
    try {
      const total = BigInt(receipt.disclosedAmountMicro);
      pedersenOpeningValid =
        total > 0n && total <= MAX_UINT64 && total === BigInt(receipt.batchTotalBudgetMicro);
    } catch {
      pedersenOpeningValid = false;
    }
    checks.push({
      name: "5. Aggregate Total Commitment Binding",
      passed: pedersenOpeningValid,
      detail: pedersenOpeningValid
        ? `Matches batch total (${formatMicroToUsdt(BigInt(receipt.batchTotalBudgetMicro))}).`
        : "Disclosed total does NOT match batch conservation target!",
    });
  }

  // Check 6: ALL 64-bit Chaum-Pedersen 1-of-2 OR Range Proofs
  let allRangesValid = receipt.batchRangeProofs.length > 0 &&
    receipt.batchRangeProofs.length === receipt.batchPedersenCommitments.length &&
    receipt.batchRangeProofs.length === receipt.batchRangeContextsHex.length;
  let totalRangeMs = 0;
  let failedRangeIdx = -1;
  if (allRangesValid) {
    for (let i = 0; i < receipt.batchRangeProofs.length; i++) {
      const expectedCtx = computeRangeContextHex(receipt.poolId, receipt.batchSaltHex, i);
      const res = verifyRange64(
        receipt.batchPedersenCommitments[i],
        receipt.batchRangeProofs[i],
        expectedCtx
      );
      totalRangeMs += res.verifyMs;
      if (!res.valid || receipt.batchRangeContextsHex[i].toLowerCase() !== expectedCtx) {
        allRangesValid = false;
        failedRangeIdx = i;
        break;
      }
    }
  }
  checks.push({
    name: "6. All 64-Bit Range Proofs (Anti-Mod-N Inflation)",
    passed: allRangesValid,
    detail: allRangesValid
      ? `${receipt.batchRangeProofs.length}x 64-bit proofs verified in ${totalRangeMs.toFixed(1)} ms (0 <= v_i < 2^64).`
      : `RANGE PROOF FAILED at note #${failedRangeIdx}: potential modular wraparound inflation!`,
  });

  // Check 7: Homomorphic Schnorr Balance Conservation NIZK
  let nizk: PedersenBalanceVerification;
  try {
    const batchTotalForCheck =
      receipt.scope === "BATCH_TOTAL"
        ? BigInt(receipt.disclosedAmountMicro)
        : BigInt(receipt.batchTotalBudgetMicro);
    nizk = verifyBalanceConservation(
      receipt.batchPedersenCommitments,
      batchTotalForCheck,
      publishedMerkleRoot,
      receipt.batchBalanceProof
    );
  } catch {
    nizk = {
      valid: false,
      verifyMs: 0,
      equation: "z·H == A + c·E",
      lhsHex: "",
      rhsHex: "",
      reason: "Invalid batch total bigint encoding.",
    };
  }
  checks.push({
    name: "7. Homomorphic Balance NIZK (z·H == A + c·E)",
    passed: nizk.valid,
    detail: nizk.valid
      ? `Verified in ${nizk.verifyMs.toFixed(2)} ms across ${receipt.batchPedersenCommitments.length} opaque EC points.`
      : nizk.reason,
  });

  if (!rootMatches) {
    return {
      verified: false,
      code: "MERKLE_ROOT_MISMATCH",
      summary: "FAILED: Receipt does not match the active pool Merkle root.",
      checks,
    };
  }
  if (!sigValid) {
    return {
      verified: false,
      code: "TAMPER_DETECTED_SIGNATURE",
      summary: "FORGERY CAUGHT: ARM AuthorityVerifyingKey.verify() rejected receipt signature!",
      checks,
    };
  }
  if (!leafBindingValid) {
    return {
      verified: false,
      code: "TAMPER_DETECTED_LEAF_BINDING",
      summary: "FORGERY CAUGHT: Batch Pedersen points are not bound to the published Merkle root!",
      checks,
    };
  }
  if (!inclusionValid) {
    return {
      verified: false,
      code: "TAMPER_DETECTED_MERKLE_PROOF",
      summary: "FORGERY CAUGHT: Merkle inclusion or ARM Resource binding failed!",
      checks,
    };
  }
  if (!pedersenOpeningValid) {
    return {
      verified: false,
      code: "TAMPER_DETECTED_PEDERSEN_OPENING",
      summary: "FORGERY CAUGHT: Claimed amount failed secp256k1 Pedersen opening!",
      checks,
    };
  }
  if (!allRangesValid) {
    return {
      verified: false,
      code: "TAMPER_DETECTED_RANGE_PROOF",
      summary: "FORGERY CAUGHT: 64-bit Chaum-Pedersen Range Proof failed (mod-N wrap blocked)!",
      checks,
    };
  }
  if (!nizk.valid) {
    return {
      verified: false,
      code: "TAMPER_DETECTED_BALANCE_NIZK",
      summary: "FORGERY CAUGHT: Homomorphic Schnorr balance proof failed!",
      checks,
    };
  }

  return {
    verified: true,
    code: "VERIFIED",
    summary:
      receipt.scope === "SINGLE_RECIPIENT"
        ? `AUDITOR VERIFIED (7/7): ${receipt.disclosedRecipientLabel} confirmed via ARM sig, Merkle leaf binding, ARM Resource, Pedersen opening, 64-bit range proofs & Schnorr NIZK (${receipt.redactedSiblings.length} siblings REDACTED).`
        : `AUDITOR VERIFIED (7/7): Batch total confirmed via ARM sig, Merkle leaf binding, 64-bit range proofs & Schnorr NIZK (all ${receipt.redactedSiblings.length} recipients REDACTED).`,
    checks,
  };
}

const RECEIPT_SIGNATURE_DOMAIN_LABEL = "ShieldVaultAuditReceiptV4";

export function buildPublicObserverView(batch: ShieldedBatch): PublicObserverView {
  return {
    network: "BNB Smart Chain Testnet (Chain ID 97)",
    executionMode: "Local Client-Side Crypto (Anvil BEP-20 E2E Verified Separately)",
    localExecutionRef: batch.localExecutionRef,
    poolId: batch.poolId,
    merkleRoot: `0x${batch.merkleTree.root}`,
    associationSetRoot: `0x${batch.associationSetRoot}`,
    leafCount: batch.notes.length,
    commitments: batch.notes.map((n) => `0x${n.commitment}`),
    armCommitments: batch.notes.map((n) => `0x${n.armCommitment}`),
    pedersenCommitments: batch.notes.map((n) => `0x${n.pedersenCommitment}`),
    rangeProofStatus: batch.allRangeProofsValid
      ? `VERIFIED (${batch.notes.length}x 64-bit Chaum-Pedersen OR-Proofs)`
      : "FAILED",
    rangeProofsHash: `0x${batch.rangeProofsHash}`,
    balanceProofStatus: batch.balanceVerification.valid
      ? `VERIFIED (secp256k1 Schnorr NIZK · ${batch.balanceVerification.verifyMs.toFixed(2)} ms)`
      : "FAILED",
    balanceProofHash: `0x${batch.balanceProof.proofHash}`,
    armActionTreeRoot: `0x${batch.armActionAuth.actionTreeRootHex}`,
    armActionVerified: batch.armActionAuth.verifiedByWasm,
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
          payAddress: encodePayAddress(),
        },
        {
          id: "r2",
          label: "Marcus Chen",
          role: "ZK Circuit Engineer",
          amountUsdt: "7250",
          payAddress: encodePayAddress(),
        },
        {
          id: "r3",
          label: "Sora Tanaka",
          role: "Security Auditor",
          amountUsdt: "5400",
          payAddress: encodePayAddress(),
        },
        {
          id: "r4",
          label: "Devon Brooks",
          role: "Design Systems",
          amountUsdt: "3350",
          payAddress: encodePayAddress(),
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
          payAddress: encodePayAddress(),
        },
        {
          id: "b2",
          label: "Audit Collective",
          role: "Medium Severity",
          amountUsdt: "2250",
          payAddress: encodePayAddress(),
        },
        {
          id: "b3",
          label: "Fuzz Research",
          role: "Low Severity",
          amountUsdt: "1000",
          payAddress: encodePayAddress(),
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
          payAddress: encodePayAddress(),
        },
        {
          id: "c2",
          label: "Kaito Audio",
          role: "Composer",
          amountUsdt: "3600",
          payAddress: encodePayAddress(),
        },
        {
          id: "c3",
          label: "Atlas Ops",
          role: "Infrastructure",
          amountUsdt: "2900",
          payAddress: encodePayAddress(),
        },
      ],
    },
  ];
}
