/**
 * Real secp256k1 Homomorphic Pedersen Commitments + Fiat-Shamir Schnorr NIZK
 * Balance Conservation Proofs — Pure BigInt TypeScript (zero external deps).
 *
 * Security model:
 * - Official secp256k1 prime field p, group order n, base point G.
 * - Independent Nothing-Up-My-Sleeve (NUMS) generator H derived via
 *   deterministic SHA-256 try-and-increment hash-to-curve.
 * - Commitment: C_i = v_i * G + r_i * H (compressed 33-byte SEC1 hex).
 * - Homomorphic balance proof:
 *     S = sum(C_i)
 *     E = S - V_total * G
 *     Proves knowledge of R = sum(r_i) mod n such that E = R * H via
 *     non-interactive Fiat-Shamir Schnorr proof (A, c, z) checking:
 *       z * H == A + c * E
 *   WITHOUT revealing any individual recipient amount v_i or blinding factor r_i.
 */

import { sha256 } from "./sha256";

export interface EcPoint {
  x: bigint;
  y: bigint;
}

export const SECP256K1_P =
  0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2fn;
export const SECP256K1_N =
  0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
export const SECP256K1_GX =
  0x79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798n;
export const SECP256K1_GY =
  0x483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8n;

export const GENERATOR_G: EcPoint = { x: SECP256K1_GX, y: SECP256K1_GY };
export const NUMS_H_DOMAIN = "SHIELDVAULT_BNB_SECP256K1_NUMS_H_V1";

export function modP(a: bigint): bigint {
  const r = a % SECP256K1_P;
  return r >= 0n ? r : r + SECP256K1_P;
}

export function modN(a: bigint): bigint {
  const r = a % SECP256K1_N;
  return r >= 0n ? r : r + SECP256K1_N;
}

export function modPow(base: bigint, exp: bigint, mod: bigint): bigint {
  let result = 1n;
  let b = ((base % mod) + mod) % mod;
  let e = exp;
  while (e > 0n) {
    if (e & 1n) result = (result * b) % mod;
    e >>= 1n;
    b = (b * b) % mod;
  }
  return result;
}

export function modInv(a: bigint, mod: bigint): bigint {
  let t = 0n;
  let newT = 1n;
  let r = mod;
  let newR = ((a % mod) + mod) % mod;
  if (newR === 0n) {
    throw new Error("Modular inverse of zero does not exist.");
  }
  while (newR !== 0n) {
    const q = r / newR;
    [t, newT] = [newT, t - q * newT];
    [r, newR] = [newR, r - q * newR];
  }
  if (r > 1n) {
    throw new Error("Value is not invertible modulo prime.");
  }
  return t < 0n ? t + mod : t;
}

export function isOnCurve(pt: EcPoint | null): boolean {
  if (pt === null) return false;
  if (pt.x < 0n || pt.x >= SECP256K1_P || pt.y < 0n || pt.y >= SECP256K1_P) return false;
  const lhs = modP(pt.y * pt.y);
  const rhs = modP(pt.x * pt.x * pt.x + 7n);
  return lhs === rhs;
}

export function pointNeg(pt: EcPoint | null): EcPoint | null {
  if (pt === null) return null;
  return { x: pt.x, y: modP(-pt.y) };
}

export function pointAdd(p1: EcPoint | null, p2: EcPoint | null): EcPoint | null {
  if (p1 === null) return p2;
  if (p2 === null) return p1;

  if (p1.x === p2.x) {
    if (modP(p1.y + p2.y) === 0n) return null; // point at infinity
    // Point doubling
    const num = modP(3n * p1.x * p1.x);
    const den = modInv(modP(2n * p1.y), SECP256K1_P);
    const lam = modP(num * den);
    const x3 = modP(lam * lam - 2n * p1.x);
    const y3 = modP(lam * (p1.x - x3) - p1.y);
    return { x: x3, y: y3 };
  }

  const num = modP(p2.y - p1.y);
  const den = modInv(modP(p2.x - p1.x), SECP256K1_P);
  const lam = modP(num * den);
  const x3 = modP(lam * lam - p1.x - p2.x);
  const y3 = modP(lam * (p1.x - x3) - p1.y);
  return { x: x3, y: y3 };
}

export function scalarMul(scalar: bigint, base: EcPoint | null): EcPoint | null {
  let k = modN(scalar);
  if (k === 0n || base === null) return null;
  let result: EcPoint | null = null;
  let addend: EcPoint | null = base;
  while (k > 0n) {
    if (k & 1n) {
      result = pointAdd(result, addend);
    }
    addend = pointAdd(addend, addend);
    k >>= 1n;
  }
  return result;
}

export function compressPoint(pt: EcPoint | null): string {
  if (pt === null) return "00".padEnd(66, "0"); // canonical identity encoding
  const prefix = (pt.y & 1n) === 0n ? "02" : "03";
  return prefix + pt.x.toString(16).padStart(64, "0");
}

export function decompressPoint(hex: string): EcPoint | null {
  const clean = hex.startsWith("0x") ? hex.slice(2).toLowerCase() : hex.toLowerCase();
  if (clean.length !== 66) {
    throw new Error(`Invalid compressed secp256k1 point length: ${clean.length}`);
  }
  if (clean === "00".padEnd(66, "0")) return null;
  const prefix = clean.slice(0, 2);
  if (prefix !== "02" && prefix !== "03") {
    throw new Error(`Invalid SEC1 compression prefix: ${prefix}`);
  }
  const x = BigInt("0x" + clean.slice(2));
  if (x >= SECP256K1_P) {
    throw new Error("Compressed point x coordinate exceeds secp256k1 prime p.");
  }
  const rhs = modP(x * x * x + 7n);
  // Since p ≡ 3 (mod 4), sqrt(rhs) = rhs^((p+1)/4) mod p
  const yCandidate = modPow(rhs, (SECP256K1_P + 1n) / 4n, SECP256K1_P);
  if (modP(yCandidate * yCandidate) !== rhs) {
    throw new Error("Decompressed point is not on secp256k1 curve.");
  }
  const wantOdd = prefix === "03";
  const y = (yCandidate & 1n) === (wantOdd ? 1n : 0n) ? yCandidate : modP(-yCandidate);
  return { x, y };
}

export function deriveNumsGeneratorH(domain: string = NUMS_H_DOMAIN): EcPoint {
  const exp = (SECP256K1_P + 1n) / 4n;
  for (let counter = 0; counter < 1024; counter++) {
    const digest = sha256(`${domain}|${counter}`);
    const x = BigInt("0x" + digest);
    if (x === 0n || x >= SECP256K1_P) continue;
    const rhs = modP(x * x * x + 7n);
    const yCandidate = modPow(rhs, exp, SECP256K1_P);
    if (modP(yCandidate * yCandidate) !== rhs) continue;
    const y = (yCandidate & 1n) === 0n ? yCandidate : modP(-yCandidate);
    const candidate: EcPoint = { x, y };
    if (isOnCurve(candidate) && candidate.x !== SECP256K1_GX) {
      return candidate;
    }
  }
  throw new Error("Failed to derive NUMS generator H on secp256k1.");
}

export const GENERATOR_H: EcPoint = deriveNumsGeneratorH();
export const GENERATOR_G_HEX = compressPoint(GENERATOR_G);
export const GENERATOR_H_HEX = compressPoint(GENERATOR_H);

export function deriveBlindingScalar(seed: string): bigint {
  const digest = sha256(`PEDERSEN_BLIND_V1|${seed}`);
  return (BigInt("0x" + digest) % (SECP256K1_N - 1n)) + 1n;
}

export function scalarToHex(s: bigint): string {
  return modN(s).toString(16).padStart(64, "0");
}

export interface PedersenCommitmentResult {
  point: EcPoint | null;
  compressedHex: string;
}

/**
 * Computes C = v*G + r*H on secp256k1.
 */
export function pedersenCommit(amountMicro: bigint, blindingScalar: bigint): PedersenCommitmentResult {
  if (amountMicro < 0n) {
    throw new Error("Pedersen amount cannot be negative.");
  }
  const r = modN(blindingScalar);
  if (r === 0n) {
    throw new Error("Pedersen blinding scalar must be non-zero mod n.");
  }
  const vG = scalarMul(amountMicro, GENERATOR_G);
  const rH = scalarMul(r, GENERATOR_H);
  const pt = pointAdd(vG, rH);
  return {
    point: pt,
    compressedHex: compressPoint(pt),
  };
}

export function verifyPedersenOpening(
  amountMicro: bigint,
  blindingScalarHex: string,
  commitmentHex: string
): boolean {
  try {
    if (amountMicro < 0n) return false;
    const cleanScalar = blindingScalarHex.startsWith("0x")
      ? blindingScalarHex.slice(2)
      : blindingScalarHex;
    if (!/^[0-9a-fA-F]{1,64}$/.test(cleanScalar)) return false;
    const r = BigInt("0x" + cleanScalar);
    if (r <= 0n || r >= SECP256K1_N) return false;
    const expected = pedersenCommit(amountMicro, r).compressedHex;
    const normActual = commitmentHex.startsWith("0x")
      ? commitmentHex.slice(2).toLowerCase()
      : commitmentHex.toLowerCase();
    return expected === normActual;
  } catch {
    return false;
  }
}

export interface PedersenBalanceProof {
  curve: "secp256k1";
  numsDomain: string;
  generatorG: string;
  generatorH: string;
  commitmentSumHex: string;
  excessPointHex: string;
  announcementAHex: string;
  challengeCHex: string;
  responseZHex: string;
  proofHash: string;
  proveMs: number;
}

export interface PedersenBalanceVerification {
  valid: boolean;
  verifyMs: number;
  equation: string;
  lhsHex: string;
  rhsHex: string;
  reason: string;
}

function nowMs(): number {
  if (typeof performance !== "undefined" && typeof performance.now === "function") {
    return performance.now();
  }
  return Date.now();
}

function computeBalanceChallenge(excessHex: string, announcementHex: string, merkleRoot: string): bigint {
  const cleanRoot = merkleRoot.startsWith("0x") ? merkleRoot.slice(2).toLowerCase() : merkleRoot.toLowerCase();
  const digest = sha256(
    `SCHNORR_BAL_V1|${GENERATOR_G_HEX}|${GENERATOR_H_HEX}|${excessHex}|${announcementHex}|${cleanRoot}`
  );
  return modN(BigInt("0x" + digest));
}

export function proveBalanceConservation(
  commitmentsHex: string[],
  totalBudgetMicro: bigint,
  blindingScalars: bigint[],
  merkleRoot: string
): PedersenBalanceProof {
  const t0 = nowMs();
  if (commitmentsHex.length === 0 || commitmentsHex.length !== blindingScalars.length) {
    throw new Error("Commitment and blinding scalar arrays must be non-empty and equal length.");
  }

  let sumPt: EcPoint | null = null;
  let sumR = 0n;
  for (let i = 0; i < commitmentsHex.length; i++) {
    sumPt = pointAdd(sumPt, decompressPoint(commitmentsHex[i]));
    sumR = modN(sumR + blindingScalars[i]);
  }

  const totalG = scalarMul(totalBudgetMicro, GENERATOR_G);
  const excessPt = pointAdd(sumPt, pointNeg(totalG));
  const sumHex = compressPoint(sumPt);
  const excessHex = compressPoint(excessPt);

  // Deterministic RFC-style nonce derivation
  const cleanRoot = merkleRoot.startsWith("0x") ? merkleRoot.slice(2).toLowerCase() : merkleRoot.toLowerCase();
  const k =
    (BigInt("0x" + sha256(`SCHNORR_K_V1|${scalarToHex(sumR)}|${excessHex}|${cleanRoot}`)) %
      (SECP256K1_N - 1n)) +
    1n;
  const announcementPt = scalarMul(k, GENERATOR_H);
  const announcementHex = compressPoint(announcementPt);
  const c = computeBalanceChallenge(excessHex, announcementHex, cleanRoot);
  const z = modN(k + c * sumR);

  const zHex = scalarToHex(z);
  const cHex = scalarToHex(c);
  const proofHash = sha256(`PEDERSEN_NIZK_HASH_V1|${excessHex}|${announcementHex}|${cHex}|${zHex}`);
  const proveMs = Math.max(0.01, Number((nowMs() - t0).toFixed(2)));

  return {
    curve: "secp256k1",
    numsDomain: NUMS_H_DOMAIN,
    generatorG: GENERATOR_G_HEX,
    generatorH: GENERATOR_H_HEX,
    commitmentSumHex: sumHex,
    excessPointHex: excessHex,
    announcementAHex: announcementHex,
    challengeCHex: cHex,
    responseZHex: zHex,
    proofHash,
    proveMs,
  };
}

export function verifyBalanceConservation(
  commitmentsHex: string[],
  totalBudgetMicro: bigint,
  merkleRoot: string,
  proof: PedersenBalanceProof
): PedersenBalanceVerification {
  const t0 = nowMs();
  try {
    if (proof.curve !== "secp256k1") {
      return {
        valid: false,
        verifyMs: Number((nowMs() - t0).toFixed(2)),
        equation: "z·H == A + c·E",
        lhsHex: "",
        rhsHex: "",
        reason: `Unsupported curve: ${proof.curve}`,
      };
    }

    if (proof.generatorH !== GENERATOR_H_HEX) {
      return {
        valid: false,
        verifyMs: Number((nowMs() - t0).toFixed(2)),
        equation: "z·H == A + c·E",
        lhsHex: "",
        rhsHex: "",
        reason: "Generator H mismatch against deterministic NUMS derivation.",
      };
    }

    let sumPt: EcPoint | null = null;
    for (const cHex of commitmentsHex) {
      const pt = decompressPoint(cHex);
      sumPt = pointAdd(sumPt, pt);
    }

    const totalG = scalarMul(totalBudgetMicro, GENERATOR_G);
    const excessPt = pointAdd(sumPt, pointNeg(totalG));
    const excessHex = compressPoint(excessPt);

    if (excessHex !== proof.excessPointHex) {
      return {
        valid: false,
        verifyMs: Number((nowMs() - t0).toFixed(2)),
        equation: "z·H == A + c·E",
        lhsHex: excessHex,
        rhsHex: proof.excessPointHex,
        reason: "Excess point E = sum(C_i) - V_total·G does not match proof transcript.",
      };
    }

    const announcementPt = decompressPoint(proof.announcementAHex);
    const c = computeBalanceChallenge(excessHex, proof.announcementAHex, merkleRoot);
    const cHex = scalarToHex(c);
    if (cHex !== proof.challengeCHex) {
      return {
        valid: false,
        verifyMs: Number((nowMs() - t0).toFixed(2)),
        equation: "z·H == A + c·E",
        lhsHex: cHex,
        rhsHex: proof.challengeCHex,
        reason: "Fiat-Shamir challenge mismatch.",
      };
    }

    if (!/^[0-9a-fA-F]{64}$/.test(proof.responseZHex)) {
      return {
        valid: false,
        verifyMs: Number((nowMs() - t0).toFixed(2)),
        equation: "z·H == A + c·E",
        lhsHex: "",
        rhsHex: "",
        reason: "Malformed Schnorr response scalar z.",
      };
    }
    const z = BigInt("0x" + proof.responseZHex);
    if (z <= 0n || z >= SECP256K1_N) {
      return {
        valid: false,
        verifyMs: Number((nowMs() - t0).toFixed(2)),
        equation: "z·H == A + c·E",
        lhsHex: "",
        rhsHex: "",
        reason: "Schnorr response z out of valid range [1, n-1].",
      };
    }

    const lhs = scalarMul(z, GENERATOR_H);
    const cE = scalarMul(c, excessPt);
    const rhs = pointAdd(announcementPt, cE);

    const lhsHex = compressPoint(lhs);
    const rhsHex = compressPoint(rhs);
    const valid = lhsHex === rhsHex;
    const verifyMs = Math.max(0.01, Number((nowMs() - t0).toFixed(2)));

    return {
      valid,
      verifyMs,
      equation: "z·H == A + c·(sum(C_i) - V_total·G)",
      lhsHex,
      rhsHex,
      reason: valid
        ? "Homomorphic balance equation holds on secp256k1 with 0 individual amounts disclosed."
        : "Elliptic-curve Schnorr balance verification FAILED (forged response or broken conservation).",
    };
  } catch (err) {
    return {
      valid: false,
      verifyMs: Number((nowMs() - t0).toFixed(2)),
      equation: "z·H == A + c·E",
      lhsHex: "",
      rhsHex: "",
      reason: err instanceof Error ? err.message : "Invalid curve point or proof encoding.",
    };
  }
}
