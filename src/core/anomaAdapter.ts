/**
 * Official AnomaPay SDK v2.0.1 & ARM Rust-WASM v2.0.0 Adapter.
 *
 * Uses the real @anomaorg/anoma-app-sdk and @anomaorg/arm-bindings WASM module:
 * - 135-byte Base64URL + CRC32 Anoma Pay Address codec:
 *     Authority PK (33B) | Discovery PK (33B) | Encryption PK (33B) | Nullifier Key Commitment (32B) | CRC32 (4B)
 * - Real Rust-WASM ActionTree & AuthoritySigningKey.authorize("TokenTransferAuthorization", ...)
 * - Real calculateLabelRef(forwarderAddress, tokenAddress)
 */

import {
  AUTH_SIGNATURE_DOMAIN,
  PAY_ADDRESS_BYTE_LENGTH,
  authorizeActions,
  calculateLabelRef,
  createUserKeyringFromIkm,
  decodePayAddress,
  encodePayAddress as sdkEncodePayAddress,
  extractUserPublicKeys,
  initSdk,
  isValidPayAddress as sdkIsValidPayAddress,
  type PayAddress,
  type UserKeyring,
} from "@anomaorg/anoma-app-sdk";
import { stringToBytes, toHex } from "@anomaorg/anoma-app-sdk/primitives";
import { Digest } from "@anomaorg/arm-bindings";
import type { Address } from "viem";
import { sha256 } from "./sha256";

export const OFFICIAL_SDK_VERSION = "2.0.1";
export const OFFICIAL_ARM_VERSION = "2.0.0";
export const ANOMA_KEYRING_SALT = "anoma-pay:keyring-seed";
// Illustrative BSC Testnet USDT & forwarder addresses for calculateLabelRef demonstration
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
  authorityPkHex: string;
  discoveryPkHex: string;
  encryptionPkHex: string;
  nullifierKeyCommitmentHex: string;
  crc32Hex: string;
  error?: string;
}

export interface ArmAuthorizationResult {
  domain: string;
  signatureHex: string;
  signatureBytes: number;
  labelRefHex: string;
  actionDigestHex: string;
  signerAuthorityPkHex: string;
  forwarderAddress: Address;
  tokenAddress: Address;
  execMs: number;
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

function bytesToHex(bytes: Uint8Array): string {
  let out = "";
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i].toString(16).padStart(2, "0");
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
  // Handle leading '1' zero bytes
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

export function deriveKeyringFromLabel(label: string, seedOverride?: string): UserKeyring {
  const seedText = seedOverride ?? `shieldvault-bnb-demo:${label.trim().toLowerCase() || "recipient"}`;
  const ikmHex = sha256(`ANOMA_IKM_V1|${seedText}`);
  const ikmBytes = stringToBytes(ikmHex);
  return createUserKeyringFromIkm(ikmBytes, ANOMA_KEYRING_SALT);
}

/**
 * Produces a 100% real 135-byte CRC32 Base64URL Anoma Pay Address via official SDK.
 */
export function deriveOfficialPayAddress(label: string, seedOverride?: string): {
  payAddress: PayAddress;
  keyring: UserKeyring;
} {
  const keyring = deriveKeyringFromLabel(label, seedOverride);
  const pubKeys = extractUserPublicKeys(keyring);
  const payAddress = sdkEncodePayAddress(pubKeys);
  return { payAddress, keyring };
}

export function isOfficialPayAddressValid(addr: string): boolean {
  try {
    return sdkIsValidPayAddress(addr.trim() as PayAddress);
  } catch {
    return false;
  }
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
        authorityPkHex: "",
        discoveryPkHex: "",
        encryptionPkHex: "",
        nullifierKeyCommitmentHex: "",
        crc32Hex: raw.length >= 4 ? bytesToHex(raw.slice(raw.length - 4)) : "",
        error:
          raw.length !== PAY_ADDRESS_BYTE_LENGTH
            ? `Expected ${PAY_ADDRESS_BYTE_LENGTH} bytes, got ${raw.length} bytes.`
            : "CRC32 checksum mismatch — Pay Address is corrupted or tampered.",
      };
    }

    const decoded = decodePayAddress(trimmed as PayAddress);
    return {
      valid: true,
      totalBytes: raw.length,
      expectedBytes: PAY_ADDRESS_BYTE_LENGTH,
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
      authorityPkHex: "",
      discoveryPkHex: "",
      encryptionPkHex: "",
      nullifierKeyCommitmentHex: "",
      crc32Hex: "",
      error: err instanceof Error ? err.message : "Invalid Base64URL Pay Address.",
    };
  }
}

/**
 * Executes real Rust-WASM Anoma Resource Machine action authorization:
 *   1. calculateLabelRef(forwarder, token)
 *   2. Digest.fromHex(merkleRoot)
 *   3. authorizeActions([actionDigest, labelRef], authoritySecretKey)
 *      under official domain "TokenTransferAuthorization".
 */
export function signBatchWithArmWasm(
  merkleRootHex: string,
  signerSeed: string,
  forwarderAddress: Address = ANOMA_FORWARDER_REF,
  tokenAddress: Address = BSC_TESTNET_USDT
): ArmAuthorizationResult {
  if (!cachedWasmStatus.ready) {
    throw new Error("Anoma ARM WASM is not initialized yet. Call ensureAnomaWasmReady() first.");
  }

  const t0 = nowMs();
  const cleanRoot = merkleRootHex.startsWith("0x")
    ? merkleRootHex.slice(2).toLowerCase()
    : merkleRootHex.toLowerCase();

  const keyring = deriveKeyringFromLabel("treasury-operator", signerSeed);
  const labelRef = calculateLabelRef(forwarderAddress, tokenAddress);
  const actionDigest = Digest.fromHex(cleanRoot);
  const signature = authorizeActions([actionDigest, labelRef], keyring.authorityKeyPair.privateKey);
  const sigBytes = signature.toBytes();

  return {
    domain: AUTH_SIGNATURE_DOMAIN,
    signatureHex: bytesToHex(sigBytes),
    signatureBytes: sigBytes.length,
    labelRefHex: bytesToHex(labelRef.toBytes()),
    actionDigestHex: cleanRoot,
    signerAuthorityPkHex: toHex(keyring.authorityKeyPair.publicKey).slice(2),
    forwarderAddress,
    tokenAddress,
    execMs: Math.max(0.01, Number((nowMs() - t0).toFixed(2))),
  };
}

export { PAY_ADDRESS_BYTE_LENGTH, AUTH_SIGNATURE_DOMAIN };
