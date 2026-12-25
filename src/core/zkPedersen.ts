/**
 * Real secp256k1 Homomorphic Pedersen Commitments + Fiat-Shamir Schnorr NIZK
 * Balance Conservation Proofs + 64-bit Chaum-Pedersen 1-of-2 OR Range Proofs
 * Pure BigInt TypeScript with Jacobian Projective Coordinates (zero external deps).
 *
 * Security model (v4.0):
 * - Official secp256k1 prime field p, group order n, base point G.
 * - Independent Nothing-Up-My-Sleeve (NUMS) generator H derived via
 *   deterministic SHA-256 try-and-increment hash-to-curve.
 * - CSPRNG scalar generation via globalThis.crypto.getRandomValues (rejection sampling mod n).
 * - Commitment: C_i = v_i * G + r_i * H (compressed 33-byte SEC1 hex).
 * - 64-bit Range Proof (eliminates modular negative-value wraparound inflation):
 *     Decomposes v = sum_{j=0}^{63} b_j * 2^j with b_j in {0, 1}.
 *     Proves each bit commitment C_j = b_j*G + r_j*H commits to 0 or 1 via a
 *     Fiat-Shamir 1-of-2 Chaum-Pedersen Sigma OR-proof, and verifies:
 *       sum_{j=0}^{63} 2^j * C_j == C
 * - Homomorphic balance proof:
 *     S = sum(C_i), E = S - V_total * G (with 0 < V_total < 2^64).
 *     Proves knowledge of R = sum(r_i) mod n s.t. E = R * H via z * H == A + c * E.
 */

import { sha256 } from "./sha256";

export interface EcPoint {
  x: bigint;
  y: bigint;
}

interface JPoint {
  X: bigint;
  Y: bigint;
  Z: bigint;
}

export const SECP256K1_P =
  0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2fn;
export const SECP256K1_N =
  0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
export const SECP256K1_GX =
  0x79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798n;
export const SECP256K1_GY =
  0x483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8n;

export const RANGE_PROOF_BITS = 64;
export const MAX_UINT64 = (1n << 64n) - 1n;

export const GENERATOR_G: EcPoint = { x: SECP256K1_GX, y: SECP256K1_GY };
export const NUMS_H_DOMAIN = "SHIELDVAULT_BNB_SECP256K1_NUMS_H_V1";

const J_INF: JPoint = { X: 0n, Y: 1n, Z: 0n };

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

function toJacobian(pt: EcPoint | null): JPoint {
  if (pt === null) return J_INF;
  return { X: pt.x, Y: pt.y, Z: 1n };
}

function fromJacobian(jp: JPoint): EcPoint | null {
  if (jp.Z === 0n) return null;
  const zInv = modInv(jp.Z, SECP256K1_P);
  const zInv2 = modP(zInv * zInv);
  const zInv3 = modP(zInv2 * zInv);
  return {
    x: modP(jp.X * zInv2),
    y: modP(jp.Y * zInv3),
  };
}

function jDouble(p: JPoint): JPoint {
  if (p.Z === 0n || p.Y === 0n) return J_INF;
  const y2 = modP(p.Y * p.Y);
  const S = modP(4n * p.X * y2);
  const M = modP(3n * p.X * p.X);
  const X3 = modP(M * M - 2n * S);
  const y4 = modP(y2 * y2);
  const Y3 = modP(M * (S - X3) - 8n * y4);
  const Z3 = modP(2n * p.Y * p.Z);
  return { X: X3, Y: Y3, Z: Z3 };
}

function jAdd(p1: JPoint, p2: JPoint): JPoint {
  if (p1.Z === 0n) return p2;
  if (p2.Z === 0n) return p1;

  const Z1Z1 = modP(p1.Z * p1.Z);
  const Z2Z2 = modP(p2.Z * p2.Z);
  const U1 = modP(p1.X * Z2Z2);
  const U2 = modP(p2.X * Z1Z1);
  const S1 = modP(p1.Y * p2.Z * Z2Z2);
  const S2 = modP(p2.Y * p1.Z * Z1Z1);

  if (U1 === U2) {
    if (S1 === S2) return jDouble(p1);
    return J_INF;
  }

  const H = modP(U2 - U1);
  const HH = modP(H * H);
  const HHH = modP(H * HH);
  const R = modP(S2 - S1);
  const V = modP(U1 * HH);

  const X3 = modP(R * R - HHH - 2n * V);
  const Y3 = modP(R * (V - X3) - S1 * HHH);
  const Z3 = modP(p1.Z * p2.Z * H);
  return { X: X3, Y: Y3, Z: Z3 };
}

function jAddAffine(p: JPoint, q: EcPoint): JPoint {
  if (p.Z === 0n) return { X: q.x, Y: q.y, Z: 1n };
  const Z1Z1 = modP(p.Z * p.Z);
  const U2 = modP(q.x * Z1Z1);
  const S2 = modP(q.y * p.Z * Z1Z1);
  if (p.X === U2) {
    if (p.Y === S2) return jDouble(p);
    return J_INF;
  }
  const H = modP(U2 - p.X);
  const HH = modP(H * H);
  const HHH = modP(H * HH);
  const R = modP(S2 - p.Y);
  const V = modP(p.X * HH);
  const X3 = modP(R * R - HHH - 2n * V);
  const Y3 = modP(R * (V - X3) - p.Y * HHH);
  const Z3 = modP(p.Z * H);
  return { X: X3, Y: Y3, Z: Z3 };
}

function jEquals(p: JPoint, q: JPoint): boolean {
  if (p.Z === 0n || q.Z === 0n) return p.Z === q.Z;
  const Z1Z1 = modP(p.Z * p.Z);
  const Z2Z2 = modP(q.Z * q.Z);
  if (modP(p.X * Z2Z2) !== modP(q.X * Z1Z1)) return false;
  return modP(p.Y * Z2Z2 * q.Z) === modP(q.Y * Z1Z1 * p.Z);
}

function batchFromJacobian(points: JPoint[]): (EcPoint | null)[] {
  const n = points.length;
  const out: (EcPoint | null)[] = new Array(n).fill(null);
  const zVals: bigint[] = [];
  const indices: number[] = [];
  for (let i = 0; i < n; i++) {
    if (points[i].Z !== 0n) {
      indices.push(i);
      zVals.push(points[i].Z);
    }
  }
  const m = zVals.length;
  if (m === 0) return out;
  const prefix: bigint[] = new Array(m);
  prefix[0] = zVals[0];
  for (let i = 1; i < m; i++) {
    prefix[i] = modP(prefix[i - 1] * zVals[i]);
  }
  let invAcc = modInv(prefix[m - 1], SECP256K1_P);
  for (let i = m - 1; i >= 0; i--) {
    const zInv = i === 0 ? invAcc : modP(invAcc * prefix[i - 1]);
    invAcc = modP(invAcc * zVals[i]);
    const idx = indices[i];
    const jp = points[idx];
    const zInv2 = modP(zInv * zInv);
    const zInv3 = modP(zInv2 * zInv);
    out[idx] = { x: modP(jp.X * zInv2), y: modP(jp.Y * zInv3) };
  }
  return out;
}

function buildSmallWindowTable(pt: EcPoint): JPoint[] {
  const wtab: JPoint[] = new Array(16);
  wtab[0] = J_INF;
  wtab[1] = toJacobian(pt);
  for (let d = 2; d < 16; d++) {
    wtab[d] = jAddAffine(wtab[d - 1], pt);
  }
  return wtab;
}

function jScalarMulWindow4(scalar: bigint, wtab: JPoint[]): JPoint {
  let k = modN(scalar);
  if (k === 0n) return J_INF;
  const nibbles: number[] = [];
  while (k > 0n) {
    nibbles.push(Number(k & 0xfn));
    k >>= 4n;
  }
  let acc = J_INF;
  for (let i = nibbles.length - 1; i >= 0; i--) {
    if (acc.Z !== 0n) {
      acc = jDouble(jDouble(jDouble(jDouble(acc))));
    }
    const d = nibbles[i];
    if (d !== 0) {
      acc = jAdd(acc, wtab[d]);
    }
  }
  return acc;
}

export function pointAdd(p1: EcPoint | null, p2: EcPoint | null): EcPoint | null {
  return fromJacobian(jAdd(toJacobian(p1), toJacobian(p2)));
}

function jScalarMul(scalar: bigint, base: JPoint): JPoint {
  let k = modN(scalar);
  if (k === 0n || base.Z === 0n) return J_INF;
  let result = J_INF;
  let addend = base;
  while (k > 0n) {
    if (k & 1n) {
      result = jAdd(result, addend);
    }
    addend = jDouble(addend);
    k >>= 1n;
  }
  return result;
}

export function scalarMul(scalar: bigint, base: EcPoint | null): EcPoint | null {
  if (base === null) return null;
  return fromJacobian(jScalarMul(scalar, toJacobian(base)));
}

export function compressPoint(pt: EcPoint | null): string {
  if (pt === null) return "00".padEnd(66, "0");
  const prefix = (pt.y & 1n) === 0n ? "02" : "03";
  return prefix + pt.x.toString(16).padStart(64, "0");
}

export function decompressPoint(hex: string): EcPoint | null {
  const clean = hex.startsWith("0x") ? hex.slice(2).toLowerCase() : hex.toLowerCase();
  if (clean.length !== 66 || !/^[0-9a-f]{66}$/.test(clean)) {
    throw new Error(`Invalid compressed secp256k1 point length/hex: ${clean.length}`);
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

// 4-bit fixed-base affine windowed lookup tables (single batch modInv at init, mixed jAddAffine!)
function buildFixedBaseTable(base: EcPoint): (EcPoint | null)[][] {
  const flat: JPoint[] = new Array(64 * 16);
  let windowBase = toJacobian(base);
  for (let w = 0; w < 64; w++) {
    const offset = w * 16;
    flat[offset] = J_INF;
    flat[offset + 1] = windowBase;
    for (let d = 2; d < 16; d++) {
      flat[offset + d] = jAdd(flat[offset + d - 1], windowBase);
    }
    windowBase = jDouble(jDouble(jDouble(jDouble(windowBase))));
  }
  const affineFlat = batchFromJacobian(flat);
  const table: (EcPoint | null)[][] = new Array(64);
  for (let w = 0; w < 64; w++) {
    table[w] = affineFlat.slice(w * 16, w * 16 + 16);
  }
  return table;
}

const G_TABLE = buildFixedBaseTable(GENERATOR_G);
const H_TABLE = buildFixedBaseTable(GENERATOR_H);

function jScalarMulFixed(scalar: bigint, table: (EcPoint | null)[][]): JPoint {
  let k = modN(scalar);
  if (k === 0n) return J_INF;
  let acc = J_INF;
  for (let w = 0; w < 64 && k > 0n; w++) {
    const nibble = Number(k & 0xfn);
    if (nibble !== 0) {
      const pt = table[w][nibble];
      if (pt !== null) {
        acc = jAddAffine(acc, pt);
      }
    }
    k >>= 4n;
  }
  return acc;
}

export function scalarMulG(scalar: bigint): EcPoint | null {
  return fromJacobian(jScalarMulFixed(scalar, G_TABLE));
}

export function scalarMulH(scalar: bigint): EcPoint | null {
  return fromJacobian(jScalarMulFixed(scalar, H_TABLE));
}

function bytesToBigInt(bytes: Uint8Array): bigint {
  let hex = "";
  for (let i = 0; i < bytes.length; i++) {
    hex += bytes[i].toString(16).padStart(2, "0");
  }
  return BigInt("0x" + (hex || "0"));
}

/**
 * Generates a cryptographically secure non-zero scalar in [1, SECP256K1_N - 1]
 * using WebCrypto CSPRNG with strict rejection sampling.
 */
export function generateRandomScalar(): bigint {
  if (typeof globalThis.crypto === "undefined" || typeof globalThis.crypto.getRandomValues !== "function") {
    throw new Error("CSPRNG (crypto.getRandomValues) is unavailable in this runtime.");
  }
  const buf = new Uint8Array(32);
  for (;;) {
    globalThis.crypto.getRandomValues(buf);
    const val = bytesToBigInt(buf);
    if (val >= 1n && val < SECP256K1_N) {
      return val;
    }
  }
}

/**
 * Deterministic scalar derivation strictly for reproducible test/oracle fixtures.
 * Never used as the default runtime blinding source!
 */
export function deriveBlindingScalar(seed: string): bigint {
  const digest = sha256(`PEDERSEN_BLIND_V1|${seed}`);
  return (BigInt("0x" + digest) % (SECP256K1_N - 1n)) + 1n;
}

export function scalarToHex(s: bigint): string {
  return modN(s).toString(16).padStart(64, "0");
}

function parseStrictScalarHex(hex: string): bigint | null {
  const clean = hex.startsWith("0x") ? hex.slice(2) : hex;
  if (!/^[0-9a-fA-F]{64}$/.test(clean)) return null;
  const val = BigInt("0x" + clean);
  if (val <= 0n || val >= SECP256K1_N) return null;
  return val;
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
  const pt = fromJacobian(jAdd(jScalarMulFixed(amountMicro, G_TABLE), jScalarMulFixed(r, H_TABLE)));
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
    if (amountMicro < 0n || amountMicro > MAX_UINT64) return false;
    const r = parseStrictScalarHex(blindingScalarHex);
    if (r === null) return false;
    const expected = pedersenCommit(amountMicro, r).compressedHex;
    const normActual = commitmentHex.startsWith("0x")
      ? commitmentHex.slice(2).toLowerCase()
      : commitmentHex.toLowerCase();
    return expected === normActual;
  } catch {
    return false;
  }
}

/* -------------------------------------------------------------------------- */
/*  64-Bit Chaum-Pedersen 1-of-2 Sigma OR-Proof Range Proofs                  */
/* -------------------------------------------------------------------------- */

export interface PedersenRangeProof64 {
  bits: 64;
  commitmentHex: string;
  contextHex: string;
  bitCommitmentsHex: string[];
  a0Hex: string[];
  a1Hex: string[];
  e0Hex: string[];
  e1Hex: string[];
  z0Hex: string[];
  z1Hex: string[];
  proofHash: string;
  proveMs: number;
}

export interface RangeProofVerification {
  valid: boolean;
  bitsChecked: number;
  verifyMs: number;
  sumCheckMatched: boolean;
  reason: string;
}

function nowMs(): number {
  if (typeof performance !== "undefined" && typeof performance.now === "function") {
    return performance.now();
  }
  return Date.now();
}

function computeBitChallenge(
  commitmentHex: string,
  bitIndex: number,
  bitCommitmentHex: string,
  a0Hex: string,
  a1Hex: string,
  contextHex: string
): bigint {
  const digest = sha256(
    `RANGE_BIT_V4|${GENERATOR_G_HEX}|${GENERATOR_H_HEX}|${commitmentHex}|${bitIndex}|${bitCommitmentHex}|${a0Hex}|${a1Hex}|${contextHex}`
  );
  return modN(BigInt("0x" + digest));
}

const INV_TWO_63 = modInv(1n << 63n, SECP256K1_N);

/**
 * Generates a real 64-bit Chaum-Pedersen 1-of-2 Sigma OR-proof proving:
 *   C = v*G + r*H with 0 <= v < 2^64
 * without revealing v or r.
 */
export function proveRange64(
  amountMicro: bigint,
  blindingScalar: bigint,
  contextHex: string,
  deterministicSeed?: string
): PedersenRangeProof64 {
  const t0 = nowMs();
  if (amountMicro < 0n || amountMicro > MAX_UINT64) {
    throw new Error(`Range proof requires 0 <= amount < 2^64, got ${amountMicro.toString()}.`);
  }
  const rTotal = modN(blindingScalar);
  if (rTotal === 0n) {
    throw new Error("Blinding scalar must be non-zero mod n.");
  }

  const nextScalar = (tag: string, counter: number): bigint => {
    if (deterministicSeed !== undefined) {
      const h = sha256(`RANGE_SCALAR_V4|${deterministicSeed}|${tag}|${counter}`);
      return (BigInt("0x" + h) % (SECP256K1_N - 1n)) + 1n;
    }
    return generateRandomScalar();
  };

  const cHex = pedersenCommit(amountMicro, rTotal).compressedHex;
  const ctxClean = contextHex.toLowerCase();

  // Split rTotal = sum_{j=0}^{63} 2^j * r_j (mod n)
  const rBits: bigint[] = new Array(RANGE_PROOF_BITS);
  let weightedSum = 0n;
  for (let j = 0; j < RANGE_PROOF_BITS - 1; j++) {
    const rj = nextScalar("r", j);
    rBits[j] = rj;
    weightedSum = modN(weightedSum + (rj << BigInt(j)));
  }
  const rLast = modN((rTotal - weightedSum) * INV_TWO_63);
  if (rLast === 0n) {
    throw new Error("Degenerate blinding split (retry with fresh CSPRNG scalar).");
  }
  rBits[RANGE_PROOF_BITS - 1] = rLast;

  const bitCommitmentsHex: string[] = new Array(RANGE_PROOF_BITS);
  const a0Hex: string[] = new Array(RANGE_PROOF_BITS);
  const a1Hex: string[] = new Array(RANGE_PROOF_BITS);
  const e0Hex: string[] = new Array(RANGE_PROOF_BITS);
  const e1Hex: string[] = new Array(RANGE_PROOF_BITS);
  const z0Hex: string[] = new Array(RANGE_PROOF_BITS);
  const z1Hex: string[] = new Array(RANGE_PROOF_BITS);

  for (let j = 0; j < RANGE_PROOF_BITS; j++) {
    const bit = (amountMicro >> BigInt(j)) & 1n;
    const rj = rBits[j];

    const rjH = jScalarMulFixed(rj, H_TABLE);
    const cjJ = bit === 1n ? jAddAffine(rjH, GENERATOR_G) : rjH;
    const cjPt = fromJacobian(cjJ);
    const cjHex = compressPoint(cjPt);

    let a0PtHex = "";
    let a1PtHex = "";
    let e0 = 0n;
    let e1 = 0n;
    let z0 = 0n;
    let z1 = 0n;

    for (let retry = 0; retry < 8; retry++) {
      if (bit === 0n) {
        // Real proof on branch 0 (C_j = r_j*H), simulated on branch 1 (C_j - G = r_j*H - G)
        // Use fixed-base tables: z1*H - e1*(C_j - G) = (z1 - e1*r_j)*H + e1*G
        const k0 = nextScalar("k0", j * 16 + retry);
        e1 = nextScalar("e1", j * 16 + retry);
        z1 = nextScalar("z1", j * 16 + retry);
        const A0 = fromJacobian(jScalarMulFixed(k0, H_TABLE));
        const A1 = fromJacobian(
          jAdd(jScalarMulFixed(modN(z1 - e1 * rj), H_TABLE), jScalarMulFixed(e1, G_TABLE))
        );
        a0PtHex = compressPoint(A0);
        a1PtHex = compressPoint(A1);
        const e = computeBitChallenge(cHex, j, cjHex, a0PtHex, a1PtHex, ctxClean);
        e0 = modN(e - e1);
        z0 = modN(k0 + e0 * rj);
      } else {
        // Simulated on branch 0, real proof on branch 1 (C_j - G = r_j*H)
        // Use fixed-base tables: z0*H - e0*C_j = (z0 - e0*r_j)*H + (-e0)*G
        const k1 = nextScalar("k1", j * 16 + retry);
        e0 = nextScalar("e0", j * 16 + retry);
        z0 = nextScalar("z0", j * 16 + retry);
        const A0 = fromJacobian(
          jAdd(jScalarMulFixed(modN(z0 - e0 * rj), H_TABLE), jScalarMulFixed(modN(-e0), G_TABLE))
        );
        const A1 = fromJacobian(jScalarMulFixed(k1, H_TABLE));
        a0PtHex = compressPoint(A0);
        a1PtHex = compressPoint(A1);
        const e = computeBitChallenge(cHex, j, cjHex, a0PtHex, a1PtHex, ctxClean);
        e1 = modN(e - e0);
        z1 = modN(k1 + e1 * rj);
      }
      if (e0 !== 0n && e1 !== 0n && z0 !== 0n && z1 !== 0n) break;
    }

    bitCommitmentsHex[j] = cjHex;
    a0Hex[j] = a0PtHex;
    a1Hex[j] = a1PtHex;
    e0Hex[j] = scalarToHex(e0);
    e1Hex[j] = scalarToHex(e1);
    z0Hex[j] = scalarToHex(z0);
    z1Hex[j] = scalarToHex(z1);
  }

  const proofHash = sha256(
    `RANGE_PROOF_HASH_V4|${cHex}|${ctxClean}|${bitCommitmentsHex.join(",")}|${e0Hex.join(",")}|${z0Hex.join(",")}|${z1Hex.join(",")}`
  );
  const proveMs = Math.max(0.01, Number((nowMs() - t0).toFixed(2)));

  return {
    bits: 64,
    commitmentHex: cHex,
    contextHex: ctxClean,
    bitCommitmentsHex,
    a0Hex,
    a1Hex,
    e0Hex,
    e1Hex,
    z0Hex,
    z1Hex,
    proofHash,
    proveMs,
  };
}

/**
 * Independently verifies a 64-bit Chaum-Pedersen 1-of-2 OR Range Proof.
 * Checks:
 *   1. All 64 bit commitments & announcements are valid non-identity secp256k1 points
 *   2. For every j in [0, 63]:
 *        (e0 + e1) mod n == H(RANGE_BIT_V4 | G | H | C | j | C_j | A0 | A1 | ctx)
 *        z0*H == A0 + e0*C_j
 *        z1*H == A1 + e1*(C_j - G)
 *   3. Sum_{j=0}^{63} 2^j * C_j == C
 */
export function verifyRange64(
  commitmentHex: string,
  proof: PedersenRangeProof64,
  expectedContextHex: string
): RangeProofVerification {
  const t0 = nowMs();
  const fail = (bitsChecked: number, sumCheckMatched: boolean, reason: string): RangeProofVerification => ({
    valid: false,
    bitsChecked,
    verifyMs: Math.max(0.01, Number((nowMs() - t0).toFixed(2))),
    sumCheckMatched,
    reason,
  });

  try {
    const normC = commitmentHex.startsWith("0x")
      ? commitmentHex.slice(2).toLowerCase()
      : commitmentHex.toLowerCase();
    const normCtx = expectedContextHex.toLowerCase();

    if (proof.bits !== RANGE_PROOF_BITS) {
      return fail(0, false, `Expected ${RANGE_PROOF_BITS}-bit range proof, got ${proof.bits}.`);
    }
    if (proof.commitmentHex.toLowerCase() !== normC) {
      return fail(0, false, "Range proof commitment binding mismatch.");
    }
    if (proof.contextHex.toLowerCase() !== normCtx) {
      return fail(0, false, "Range proof Fiat-Shamir context mismatch.");
    }
    if (
      proof.bitCommitmentsHex.length !== RANGE_PROOF_BITS ||
      proof.a0Hex.length !== RANGE_PROOF_BITS ||
      proof.a1Hex.length !== RANGE_PROOF_BITS ||
      proof.e0Hex.length !== RANGE_PROOF_BITS ||
      proof.e1Hex.length !== RANGE_PROOF_BITS ||
      proof.z0Hex.length !== RANGE_PROOF_BITS ||
      proof.z1Hex.length !== RANGE_PROOF_BITS
    ) {
      return fail(0, false, "Malformed range proof array length.");
    }

    const cPt = decompressPoint(normC);
    if (cPt === null) {
      return fail(0, false, "Target commitment cannot be the identity point.");
    }

    const cjJacobian: JPoint[] = new Array(RANGE_PROOF_BITS);

    for (let j = 0; j < RANGE_PROOF_BITS; j++) {
      const cj = decompressPoint(proof.bitCommitmentsHex[j]);
      const a0 = decompressPoint(proof.a0Hex[j]);
      const a1 = decompressPoint(proof.a1Hex[j]);
      if (cj === null || a0 === null || a1 === null) {
        return fail(j, false, `Bit ${j}: identity point rejected.`);
      }

      const e0 = parseStrictScalarHex(proof.e0Hex[j]);
      const e1 = parseStrictScalarHex(proof.e1Hex[j]);
      const z0 = parseStrictScalarHex(proof.z0Hex[j]);
      const z1 = parseStrictScalarHex(proof.z1Hex[j]);
      if (e0 === null || e1 === null || z0 === null || z1 === null) {
        return fail(j, false, `Bit ${j}: scalar out of valid range [1, n-1].`);
      }

      const expectedE = computeBitChallenge(
        normC,
        j,
        proof.bitCommitmentsHex[j].toLowerCase(),
        proof.a0Hex[j].toLowerCase(),
        proof.a1Hex[j].toLowerCase(),
        normCtx
      );
      if (modN(e0 + e1) !== expectedE) {
        return fail(j, false, `Bit ${j}: Fiat-Shamir challenge split e0 + e1 != e.`);
      }

      const cjJ = toJacobian(cj);
      const cTab = buildSmallWindowTable(cj);
      cjJacobian[j] = cjJ;

      const lhs0J = jScalarMulFixed(z0, H_TABLE);
      const rhs0J = jAddAffine(jScalarMulWindow4(e0, cTab), a0);
      if (!jEquals(lhs0J, rhs0J)) {
        return fail(j, false, `Bit ${j}: branch-0 equation z0·H == A0 + e0·C_j failed.`);
      }

      const lhs1J = jScalarMulFixed(z1, H_TABLE);
      const rhs1J = jAdd(
        jAddAffine(jScalarMulWindow4(e1, cTab), a1),
        jScalarMulFixed(modN(-e1), G_TABLE)
      );
      if (!jEquals(lhs1J, rhs1J)) {
        return fail(j, false, `Bit ${j}: branch-1 equation z1·H == A1 + e1·(C_j - G) failed.`);
      }
    }

    // Check sum_{j=0}^{63} 2^j * C_j == C via Horner doubling from MSB (63) down to 0
    let acc = J_INF;
    for (let j = RANGE_PROOF_BITS - 1; j >= 0; j--) {
      acc = jAdd(jDouble(acc), cjJacobian[j]);
    }
    if (!jEquals(acc, toJacobian(cPt))) {
      return fail(RANGE_PROOF_BITS, false, "Weighted bit commitment sum != target commitment C.");
    }

    const expectedProofHash = sha256(
      `RANGE_PROOF_HASH_V4|${normC}|${normCtx}|${proof.bitCommitmentsHex.map((h) => h.toLowerCase()).join(",")}|${proof.e0Hex.map((h) => h.toLowerCase()).join(",")}|${proof.z0Hex.map((h) => h.toLowerCase()).join(",")}|${proof.z1Hex.map((h) => h.toLowerCase()).join(",")}`
    );
    if ((proof.proofHash || "").toLowerCase() !== expectedProofHash) {
      return fail(RANGE_PROOF_BITS, true, "Range proof transcript proofHash mismatch.");
    }

    return {
      valid: true,
      bitsChecked: RANGE_PROOF_BITS,
      verifyMs: Math.max(0.01, Number((nowMs() - t0).toFixed(2))),
      sumCheckMatched: true,
      reason: "64-bit Chaum-Pedersen 1-of-2 OR range proof verified (0 <= v < 2^64).",
    };
  } catch (err) {
    return fail(0, false, err instanceof Error ? err.message : "Invalid range proof encoding.");
  }
}

/* -------------------------------------------------------------------------- */
/*  Homomorphic Schnorr Balance Conservation NIZK                             */
/* -------------------------------------------------------------------------- */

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
  if (totalBudgetMicro <= 0n || totalBudgetMicro > MAX_UINT64) {
    throw new Error("Total budget must be in (0, 2^64 - 1].");
  }

  let sumJ = J_INF;
  let sumR = 0n;
  for (let i = 0; i < commitmentsHex.length; i++) {
    sumJ = jAdd(sumJ, toJacobian(decompressPoint(commitmentsHex[i])));
    sumR = modN(sumR + blindingScalars[i]);
  }

  const totalGJ = jScalarMulFixed(totalBudgetMicro, G_TABLE);
  const negTotalG = fromJacobian(totalGJ);
  const excessJ = jAdd(sumJ, toJacobian(pointNeg(negTotalG)));
  const sumHex = compressPoint(fromJacobian(sumJ));
  const excessHex = compressPoint(fromJacobian(excessJ));

  const cleanRoot = merkleRoot.startsWith("0x") ? merkleRoot.slice(2).toLowerCase() : merkleRoot.toLowerCase();
  const k =
    (BigInt("0x" + sha256(`SCHNORR_K_V1|${scalarToHex(sumR)}|${excessHex}|${cleanRoot}`)) %
      (SECP256K1_N - 1n)) +
    1n;
  const announcementHex = compressPoint(fromJacobian(jScalarMulFixed(k, H_TABLE)));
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
  const fail = (lhsHex: string, rhsHex: string, reason: string): PedersenBalanceVerification => ({
    valid: false,
    verifyMs: Math.max(0.01, Number((nowMs() - t0).toFixed(2))),
    equation: "z·H == A + c·E",
    lhsHex,
    rhsHex,
    reason,
  });

  try {
    if (proof.curve !== "secp256k1") {
      return fail("", "", `Unsupported curve: ${proof.curve}`);
    }
    if (proof.generatorH !== GENERATOR_H_HEX) {
      return fail("", "", "Generator H mismatch against deterministic NUMS derivation.");
    }
    if (totalBudgetMicro <= 0n || totalBudgetMicro > MAX_UINT64) {
      return fail("", "", "Total budget out of uint64 bounds (0, 2^64 - 1].");
    }
    if (commitmentsHex.length === 0) {
      return fail("", "", "Commitment list cannot be empty.");
    }

    let sumJ = J_INF;
    for (const cHex of commitmentsHex) {
      sumJ = jAdd(sumJ, toJacobian(decompressPoint(cHex)));
    }

    const totalG = fromJacobian(jScalarMulFixed(totalBudgetMicro, G_TABLE));
    const excessJ = jAdd(sumJ, toJacobian(pointNeg(totalG)));
    const excessHex = compressPoint(fromJacobian(excessJ));

    if (excessHex !== proof.excessPointHex) {
      return fail(excessHex, proof.excessPointHex, "Excess point E = sum(C_i) - V_total·G does not match proof transcript.");
    }

    const announcementPt = decompressPoint(proof.announcementAHex);
    const c = computeBalanceChallenge(excessHex, proof.announcementAHex, merkleRoot);
    const cHex = scalarToHex(c);
    if (cHex !== proof.challengeCHex) {
      return fail(cHex, proof.challengeCHex, "Fiat-Shamir challenge mismatch.");
    }

    const z = parseStrictScalarHex(proof.responseZHex);
    if (z === null) {
      return fail("", "", "Schnorr response z out of valid range [1, n-1].");
    }

    const lhsHex = compressPoint(fromJacobian(jScalarMulFixed(z, H_TABLE)));
    const rhsHex = compressPoint(fromJacobian(jAdd(toJacobian(announcementPt), jScalarMul(c, excessJ))));
    if (lhsHex !== rhsHex) {
      return fail(
        lhsHex,
        rhsHex,
        "Elliptic-curve Schnorr balance verification FAILED (forged response or broken conservation)."
      );
    }

    const expectedProofHash = sha256(
      `PEDERSEN_NIZK_HASH_V1|${excessHex}|${proof.announcementAHex.toLowerCase()}|${cHex}|${proof.responseZHex.toLowerCase()}`
    );
    if ((proof.proofHash || "").toLowerCase() !== expectedProofHash) {
      return fail(lhsHex, rhsHex, "Balance proof transcript proofHash mismatch.");
    }

    const valid = true;
    const verifyMs = Math.max(0.01, Number((nowMs() - t0).toFixed(2)));

    return {
      valid,
      verifyMs,
      equation: "z·H == A + c·(sum(C_i) - V_total·G)",
      lhsHex,
      rhsHex,
      reason: "Homomorphic balance equation holds on secp256k1 with 0 individual amounts disclosed.",
    };
  } catch (err) {
    return fail("", "", err instanceof Error ? err.message : "Invalid curve point or proof encoding.");
  }
}
