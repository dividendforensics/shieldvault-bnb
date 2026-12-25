/**
 * Official AnomaPay SDK v2.0.1 & ARM Rust-WASM v2.0.0 Adapter (v4.0 Full Lifecycle).
 *
 * Uses the real @anomaorg/anoma-app-sdk and @anomaorg/arm-bindings Rust-WASM module:
 * - CSPRNG createUserKeyring() by default (zero public-name key derivation!)
 * - 135-byte raw (~184-char, typically 182-185 chars Base58 + CRC32) Anoma Pay Address codec
 * - Real ARM Resource.create(), resource.commitment(), resource.nullifier(), resource.encode()/decode()
 * - Real ARM Ciphertext.encrypt() / Ciphertext.decrypt() (rejects wrong key cryptographically!)
 * - Real ARM ActionTree, tree.root(), tree.toWitness() (Permit2 witness)
 * - Real ARM AuthoritySigningKey.authorize/sign + AuthorityVerifyingKey.verify()!
 */

import {
  AUTH_SIGNATURE_DOMAIN,
  PAY_ADDRESS_BYTE_LENGTH,
  calculateLabelRef,
  calculateValueRefFromAuth,
  createUserKeyring,
  createUserKeyringFromIkm,
  decodePayAddress,
  encodePayAddress as sdkEncodePayAddress,
  extractUserPublicKeys,
  initSdk,
  isValidPayAddress as sdkIsValidPayAddress,
  type PayAddress,
  type UserKeyring,
  type UserPublicKeys,
} from "@anomaorg/anoma-app-sdk";
import { stringToBytes, toHex } from "@anomaorg/anoma-app-sdk/primitives";
import {
  ActionTree,
  AuthoritySignature,
  AuthoritySigningKey,
  AuthorityVerifyingKey,
  Ciphertext,
  Digest,
  NullifierKey,
  NullifierKeyCommitment,
  PublicKey,
  Resource,
  SecretKey,
  deriveNonceFromNullifiers,
  hashBytes,
  randomBytes,
  type EncodedResource,
} from "@anomaorg/arm-bindings";
import type { Address } from "viem";
import { sha256 } from "./sha256";

export const OFFICIAL_SDK_VERSION = "2.0.1";
export const OFFICIAL_ARM_VERSION = "2.0.0";
export const ANOMA_KEYRING_SALT = "anoma-pay:keyring-seed";
export const RECEIPT_SIGNATURE_DOMAIN = "ShieldVaultAuditReceiptV4";
// Reference BSC Testnet USDT contract address (used strictly for ARM calculateLabelRef binding)
export const BSC_TESTNET_USDT: Address = "0x337610d27c682E347C9cD60BD4b3b107C9d34dDd";
export const ANOMA_FORWARDER_REF: Address = "0x000000000000000000000000000000000000A097";

export interface AnomaWasmStatus {
  ready: boolean;
  sdkVersion: string;
  armBindingsVersion: string;
  initMs: number;
  error?: string;
}

export interface DecodedPayAddressReport {
  valid: boolean;
  totalBytes: number;
  expectedBytes: number;
  stringLength: number;
  authorityPkHex: string;
  discoveryPkHex: string;
  encryptionPkHex: string;
  nullifierKeyCommitmentHex: string;
  crc32Hex: string;
  error?: string;
}

export interface ArmShieldedNoteArtifact {
  encodedResource: EncodedResource;
  armCommitmentHex: string;
  armNullifierHex: string;
  derivedNonceHex: string;
  labelRefHex: string;
  valueRefHex: string;
  logicRefHex: string;
  ciphertextHex: string;
  ciphertextWords: number;
  ciphertextHashHex: string;
  recipientEncryptionSkHex: string; // Retained ONLY inside client demo wallet for decrypt test
  recipientEncryptionPkHex: string;
  recipientNullifierKeyHex: string; // Retained ONLY inside client demo wallet for spend test
}

export interface ArmActionAuthResult {
  domain: string;
  actionTreeRootHex: string;
  permit2WitnessHex: string;
  tagCount: number;
  signatureHex: string;
  signatureBytes: number;
  signerAuthorityPkHex: string;
  verifiedByWasm: boolean;
  execMs: number;
}

export interface AnomaParametersPreview {
  schema: "anoma-app-sdk/v2.0.1";
  actionTreeRootHex: string;
  permit2WitnessHex: string;
  consumedNullifiers: string[];
  createdCommitments: string[];
  authorizationDomain: string;
  authorizationSignatureHex: string;
  signerAuthorityPkHex: string;
  verified: boolean;
}

let wasmInitPromise: Promise<AnomaWasmStatus> | null = null;
let cachedWasmStatus: AnomaWasmStatus = {
  ready: false,
  sdkVersion: OFFICIAL_SDK_VERSION,
  armBindingsVersion: OFFICIAL_ARM_VERSION,
  initMs: 0,
};

function nowMs(): number {
  if (typeof performance !== "undefined" && typeof performance.now === "function") {
    return performance.now();
  }
  return Date.now();
}

export function bytesToHex(bytes: Uint8Array): string {
  let out = "";
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i].toString(16).padStart(2, "0");
  }
  return out;
}

export function hexToBytes(hex: string): Uint8Array {
  const clean = hex.startsWith("0x") ? hex.slice(2).toLowerCase() : hex.toLowerCase();
  if (clean.length % 2 !== 0 || !/^[0-9a-f]*$/.test(clean)) {
    throw new Error(`Invalid hex string (len=${clean.length}).`);
  }
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = Number.parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

function decodeBase58(input: string): Uint8Array {
  const alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
  if (!input) return new Uint8Array(0);
  const bytes: number[] = [0];
  for (let i = 0; i < input.length; i++) {
    const val = alphabet.indexOf(input[i]);
    if (val < 0) throw new Error(`Invalid Base58 character: "${input[i]}"`);
    let carry = val;
    for (let j = 0; j < bytes.length; j++) {
      const x = bytes[j] * 58 + carry;
      bytes[j] = x & 0xff;
      carry = x >> 8;
    }
    while (carry > 0) {
      bytes.push(carry & 0xff);
      carry >>= 8;
    }
  }
  for (let i = 0; i < input.length && input[i] === "1"; i++) {
    bytes.push(0);
  }
  return new Uint8Array(bytes.reverse());
}

export function isAnomaWasmReady(): boolean {
  return cachedWasmStatus.ready;
}

export function getCachedAnomaWasmStatus(): AnomaWasmStatus {
  return cachedWasmStatus;
}

export async function ensureAnomaWasmReady(): Promise<AnomaWasmStatus> {
  if (cachedWasmStatus.ready) return cachedWasmStatus;
  if (wasmInitPromise) return wasmInitPromise;

  const t0 = nowMs();
  wasmInitPromise = initSdk()
    .then(() => {
      cachedWasmStatus = {
        ready: true,
        sdkVersion: OFFICIAL_SDK_VERSION,
        armBindingsVersion: OFFICIAL_ARM_VERSION,
        initMs: Math.max(0.01, Number((nowMs() - t0).toFixed(2))),
      };
      return cachedWasmStatus;
    })
    .catch((err: unknown) => {
      wasmInitPromise = null;
      cachedWasmStatus = {
        ready: false,
        sdkVersion: OFFICIAL_SDK_VERSION,
        armBindingsVersion: OFFICIAL_ARM_VERSION,
        initMs: Math.max(0.01, Number((nowMs() - t0).toFixed(2))),
        error: err instanceof Error ? err.message : String(err),
      };
      return cachedWasmStatus;
    });

  return wasmInitPromise;
}

/**
 * Generates a fresh CSPRNG-backed Anoma UserKeyring via official SDK.
 */
export function createRandomUserKeyring(): UserKeyring {
  return createUserKeyring();
}

/**
 * Deterministic keyring strictly for reproducible test/oracle fixtures.
 * Never used as the default runtime key generator!
 */
export function deriveDeterministicTestKeyring(seedTag: string): UserKeyring {
  const ikmHex = sha256(`ANOMA_TEST_IKM_V4|${seedTag}`);
  return createUserKeyringFromIkm(stringToBytes(ikmHex), ANOMA_KEYRING_SALT);
}

/**
 * Encodes an authentic 135-byte raw (~184-char, typically 182-185 chars Base58 + CRC32) Anoma Pay Address.
 * Uses CSPRNG by default; pass explicit `deterministicTestSeed` ONLY in tests/oracles.
 */
export function generateOfficialPayAddress(deterministicTestSeed?: string): {
  payAddress: PayAddress;
  keyring: UserKeyring;
  publicKeys: UserPublicKeys;
} {
  const keyring =
    deterministicTestSeed !== undefined
      ? deriveDeterministicTestKeyring(deterministicTestSeed)
      : createRandomUserKeyring();
  const publicKeys = extractUserPublicKeys(keyring);
  const payAddress = sdkEncodePayAddress(publicKeys);
  return { payAddress, keyring, publicKeys };
}

export function isOfficialPayAddressValid(addr: string): boolean {
  try {
    return sdkIsValidPayAddress(addr.trim() as PayAddress);
  } catch {
    return false;
  }
}

export function decodeOfficialPayAddress(addr: string): UserPublicKeys {
  return decodePayAddress(addr.trim() as PayAddress);
}

export function inspectOfficialPayAddress(addr: string): DecodedPayAddressReport {
  const trimmed = addr.trim();
  try {
    const raw = decodeBase58(trimmed);
    const valid = sdkIsValidPayAddress(trimmed as PayAddress);
    if (!valid || raw.length !== PAY_ADDRESS_BYTE_LENGTH) {
      return {
        valid: false,
        totalBytes: raw.length,
        expectedBytes: PAY_ADDRESS_BYTE_LENGTH,
        stringLength: trimmed.length,
        authorityPkHex: "",
        discoveryPkHex: "",
        encryptionPkHex: "",
        nullifierKeyCommitmentHex: "",
        crc32Hex: raw.length >= 4 ? bytesToHex(raw.slice(raw.length - 4)) : "",
        error:
          raw.length !== PAY_ADDRESS_BYTE_LENGTH
            ? `Expected ${PAY_ADDRESS_BYTE_LENGTH} raw bytes, got ${raw.length} bytes.`
            : "CRC32 checksum mismatch — Pay Address is corrupted or tampered.",
      };
    }

    const decoded = decodePayAddress(trimmed as PayAddress);
    return {
      valid: true,
      totalBytes: raw.length,
      expectedBytes: PAY_ADDRESS_BYTE_LENGTH,
      stringLength: trimmed.length,
      authorityPkHex: bytesToHex(decoded.authorityPublicKey),
      discoveryPkHex: bytesToHex(decoded.discoveryPublicKey),
      encryptionPkHex: bytesToHex(decoded.encryptionPublicKey),
      nullifierKeyCommitmentHex: bytesToHex(decoded.nullifierKeyCommitment),
      crc32Hex: bytesToHex(raw.slice(131, 135)),
    };
  } catch (err) {
    return {
      valid: false,
      totalBytes: 0,
      expectedBytes: PAY_ADDRESS_BYTE_LENGTH,
      stringLength: trimmed.length,
      authorityPkHex: "",
      discoveryPkHex: "",
      encryptionPkHex: "",
      nullifierKeyCommitmentHex: "",
      crc32Hex: "",
      error: err instanceof Error ? err.message : "Invalid Base58 Pay Address.",
    };
  }
}

/**
 * Full real Rust-WASM ARM shielded note creation:
 *   1. Resource.create(logicRef, labelRef, quantity, valueRef, isEphemeral=false, nonce, nkCmt)
 *   2. resource.commitment() & resource.nullifier(nk) & deriveNonceFromNullifiers()
 *   3. Ciphertext.encrypt(noteJsonBytes, recvEncPk, senderEncSk)
 */
export function createArmShieldedNote(params: {
  quantityMicro: bigint;
  recipientKeyring: UserKeyring;
  senderKeyring: UserKeyring;
  memoPayload: Record<string, string>;
  outputIndex: number;
  forwarderAddress?: Address;
  tokenAddress?: Address;
  deterministicNonceHex?: string;
}): ArmShieldedNoteArtifact {
  if (!cachedWasmStatus.ready) {
    throw new Error("Anoma ARM WASM not initialized. Call ensureAnomaWasmReady() first.");
  }
  const {
    quantityMicro,
    recipientKeyring,
    senderKeyring,
    memoPayload,
    outputIndex,
    forwarderAddress = ANOMA_FORWARDER_REF,
    tokenAddress = BSC_TESTNET_USDT,
    deterministicNonceHex,
  } = params;

  const recvPub = extractUserPublicKeys(recipientKeyring);
  const logicRef = hashBytes(new TextEncoder().encode("SHIELDVAULT_BNB_TRANSFER_LOGIC_V4"));
  const labelRef = calculateLabelRef(forwarderAddress, tokenAddress);
  const recvAuthVk = new AuthorityVerifyingKey(recvPub.authorityPublicKey);
  const valueRef = calculateValueRefFromAuth(recvAuthVk, toHex(recvPub.encryptionPublicKey));

  const nonceBytes =
    deterministicNonceHex !== undefined ? hexToBytes(deterministicNonceHex) : randomBytes();
  const nonce = Digest.fromBytes(nonceBytes);
  const nkCmt = new NullifierKeyCommitment(recvPub.nullifierKeyCommitment);

  const resource = Resource.create(
    logicRef,
    labelRef,
    quantityMicro,
    valueRef,
    false,
    nonce,
    nkCmt
  );

  const encodedResource = resource.encode();
  const armCommitmentHex = resource.commitment().toHex().toLowerCase();
  const nk = new NullifierKey(recipientKeyring.nullifierKeyPair.nk);
  const nfDigest = resource.nullifier(nk);
  const armNullifierHex = nfDigest.toHex().toLowerCase();
  const derivedNonceHex = deriveNonceFromNullifiers(outputIndex, [nfDigest]).toHex().toLowerCase();

  // Encrypt note opening memo using real ARM Rust-WASM Ciphertext.encrypt
  const senderEncSk = new SecretKey(senderKeyring.encryptionKeyPair.privateKey);
  const recvEncPk = new PublicKey(recvPub.encryptionPublicKey);
  const plaintext = new TextEncoder().encode(
    JSON.stringify({
      ...memoPayload,
      quantityMicro: quantityMicro.toString(),
      armCommitmentHex,
      nonceHex: bytesToHex(nonceBytes),
    })
  );
  const ct = Ciphertext.encrypt(plaintext, recvEncPk, senderEncSk);
  const ctBytes = ct.inner();
  const ciphertextHex = bytesToHex(ctBytes);
  const ciphertextHashHex = sha256(`ARM_CT_V4|${ciphertextHex}`);

  return {
    encodedResource,
    armCommitmentHex,
    armNullifierHex,
    derivedNonceHex,
    labelRefHex: labelRef.toHex().toLowerCase(),
    valueRefHex: valueRef.toHex().toLowerCase(),
    logicRefHex: logicRef.toHex().toLowerCase(),
    ciphertextHex,
    ciphertextWords: ct.asWords().length,
    ciphertextHashHex,
    recipientEncryptionSkHex: bytesToHex(recipientKeyring.encryptionKeyPair.privateKey),
    recipientEncryptionPkHex: bytesToHex(recvPub.encryptionPublicKey),
    recipientNullifierKeyHex: bytesToHex(recipientKeyring.nullifierKeyPair.nk),
  };
}

/**
 * Re-computes an ARM Resource commitment from its encoded fields via Rust-WASM.
 */
export function verifyEncodedArmResource(
  encoded: EncodedResource,
  expectedCommitmentHex: string,
  expectedQuantityMicro: bigint
): boolean {
  try {
    if (!cachedWasmStatus.ready) return false;
    const res = Resource.decode(encoded);
    const cmt = res.commitment().toHex().toLowerCase();
    return cmt === expectedCommitmentHex.toLowerCase() && encoded.quantity === expectedQuantityMicro;
  } catch {
    return false;
  }
}

/**
 * Decrypts a real ARM Rust-WASM Ciphertext payload.
 * Throws cryptographically if given any key other than the intended recipient's secret key.
 */
export function decryptArmNoteCiphertext(
  ciphertextHex: string,
  receiverEncryptionSkHex: string
): Record<string, string> {
  if (!cachedWasmStatus.ready) {
    throw new Error("Anoma ARM WASM not initialized.");
  }
  const ct = Ciphertext.fromBytes(hexToBytes(ciphertextHex));
  const sk = new SecretKey(hexToBytes(receiverEncryptionSkHex));
  const decryptedBytes = ct.decrypt(sk);
  return JSON.parse(new TextDecoder().decode(decryptedBytes)) as Record<string, string>;
}

/**
 * Builds an authentic ARM ActionTree over all consumed nullifiers + created commitments,
 * signs under official domain "TokenTransferAuthorization", AND immediately verifies
 * the signature with real Rust-WASM AuthorityVerifyingKey.verify().
 */
export function authorizeAndVerifyArmAction(
  consumedNullifiersHex: string[],
  createdCommitmentsHex: string[],
  operatorKeyring: UserKeyring
): ArmActionAuthResult {
  if (!cachedWasmStatus.ready) {
    throw new Error("Anoma ARM WASM not initialized. Call ensureAnomaWasmReady() first.");
  }
  const t0 = nowMs();
  const leaves: Digest[] = [
    ...consumedNullifiersHex.map((h) => Digest.fromHex(h.replace(/^0x/, ""))),
    ...createdCommitmentsHex.map((h) => Digest.fromHex(h.replace(/^0x/, ""))),
  ];
  if (leaves.length === 0) {
    throw new Error("ActionTree requires at least one tag leaf.");
  }

  const tree = new ActionTree(leaves);
  const root = tree.root();
  const permit2WitnessHex = tree.toWitness();
  const authSk = AuthoritySigningKey.fromBytes(operatorKeyring.authorityKeyPair.privateKey);
  const authVk = AuthorityVerifyingKey.fromSigningKey(authSk);
  const sig = authSk.authorize(AUTH_SIGNATURE_DOMAIN, tree);

  // Real Rust-WASM cryptographic verification (throws on invalid signature!)
  authVk.verify(AUTH_SIGNATURE_DOMAIN, root.toBytes(), sig);

  const sigBytes = sig.toBytes();
  return {
    domain: AUTH_SIGNATURE_DOMAIN,
    actionTreeRootHex: root.toHex().toLowerCase(),
    permit2WitnessHex,
    tagCount: leaves.length,
    signatureHex: bytesToHex(sigBytes),
    signatureBytes: sigBytes.length,
    signerAuthorityPkHex: bytesToHex(operatorKeyring.authorityKeyPair.publicKey),
    verifiedByWasm: true,
    execMs: Math.max(0.01, Number((nowMs() - t0).toFixed(2))),
  };
}

/**
 * Standalone Rust-WASM verifier for an ARM TokenTransferAuthorization signature.
 */
export function verifyArmActionSignature(
  tagDigestsHex: string[],
  signatureHex: string,
  expectedAuthorityPkHex: string
): boolean {
  try {
    if (!cachedWasmStatus.ready || tagDigestsHex.length === 0) return false;
    const tree = new ActionTree(tagDigestsHex.map((h) => Digest.fromHex(h.replace(/^0x/, ""))));
    const root = tree.root();
    const vk = new AuthorityVerifyingKey(hexToBytes(expectedAuthorityPkHex));
    const sig = AuthoritySignature.fromBytes(hexToBytes(signatureHex));
    vk.verify(AUTH_SIGNATURE_DOMAIN, root.toBytes(), sig);
    return true;
  } catch {
    return false;
  }
}

/**
 * Signs arbitrary canonical bytes (e.g. Selective-Disclosure Audit Receipt) using
 * real Rust-WASM AuthoritySigningKey.sign() with dedicated domain separation.
 */
export function signAuditReceiptWithArm(
  canonicalPayload: string,
  operatorKeyring: UserKeyring
): { signatureHex: string; signerAuthorityPkHex: string; domain: string } {
  if (!cachedWasmStatus.ready) {
    throw new Error("Anoma ARM WASM not initialized.");
  }
  const authSk = AuthoritySigningKey.fromBytes(operatorKeyring.authorityKeyPair.privateKey);
  const msgBytes = new TextEncoder().encode(canonicalPayload);
  const sig = authSk.sign(RECEIPT_SIGNATURE_DOMAIN, msgBytes);
  return {
    signatureHex: bytesToHex(sig.toBytes()),
    signerAuthorityPkHex: bytesToHex(operatorKeyring.authorityKeyPair.publicKey),
    domain: RECEIPT_SIGNATURE_DOMAIN,
  };
}

/**
 * Verifies an ARM-signed Selective-Disclosure Audit Receipt via real Rust-WASM
 * AuthorityVerifyingKey.verify() against the trusted operator public key.
 */
export function verifyAuditReceiptWithArm(
  canonicalPayload: string,
  signatureHex: string,
  expectedOperatorAuthorityPkHex: string
): boolean {
  try {
    if (!cachedWasmStatus.ready) return false;
    const vk = new AuthorityVerifyingKey(hexToBytes(expectedOperatorAuthorityPkHex));
    const sig = AuthoritySignature.fromBytes(hexToBytes(signatureHex));
    vk.verify(RECEIPT_SIGNATURE_DOMAIN, new TextEncoder().encode(canonicalPayload), sig);
    return true;
  } catch {
    return false;
  }
}

export function buildAnomaParametersPreview(
  consumedNullifiers: string[],
  createdCommitments: string[],
  actionAuth: ArmActionAuthResult
): AnomaParametersPreview {
  return {
    schema: "anoma-app-sdk/v2.0.1",
    actionTreeRootHex: actionAuth.actionTreeRootHex,
    permit2WitnessHex: actionAuth.permit2WitnessHex,
    consumedNullifiers,
    createdCommitments,
    authorizationDomain: actionAuth.domain,
    authorizationSignatureHex: actionAuth.signatureHex,
    signerAuthorityPkHex: actionAuth.signerAuthorityPkHex,
    verified: actionAuth.verifiedByWasm,
  };
}

export { PAY_ADDRESS_BYTE_LENGTH, AUTH_SIGNATURE_DOMAIN };
