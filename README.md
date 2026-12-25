# ShieldVault BNB v4.1

**Official `@anomaorg/anoma-app-sdk@2.0.1` Full Rust-WASM Lifecycle, 64-Bit Chaum-Pedersen Range Proofs, 7-Check ARM-Signed Selective-Disclosure Auditor & Hardened Foundry-Verified BEP-20 Custody Pool on BNB Chain**

Built fresh for the **BNB Chain Privacy Hackathon (HackQuest · Dec 2026–Jan 2027)** targeting the **AnomaPay Track ("Onchain Privacy Made Easy", $10,000)** with **Privacy Pools Association-Set Compliance** and **BNB Smart Chain Testnet (Chain ID 97)** support.

- **Live Demo:** https://dividendforensics.github.io/shieldvault-bnb/
- **Repository:** https://github.com/dividendforensics/shieldvault-bnb
- **Release:** https://github.com/dividendforensics/shieldvault-bnb/releases/tag/v4.1.0
- **Submission Pack:** [`docs/MUSE-SUBMISSION-PACK.md`](docs/MUSE-SUBMISSION-PACK.md)

## Security & Architecture Highlights (v4.1.0)

Every critical and high finding from both the v3.0 and v4.0 independent hostile red-team audits has been closed:

1. **Full Official AnomaPay Rust-WASM Lifecycle (`src/core/anomaAdapter.ts`):**
   - Runs `@anomaorg/anoma-app-sdk@2.0.1` + `@anomaorg/arm-bindings@2.0.0` (536 KB Rust-WASM) directly in the browser.
   - **CSPRNG `createUserKeyring()`** by default (zero public-name key derivation).
   - **Authentic Pay Address Codec:** 135 raw bytes (`33B Authority PK | 33B Discovery PK | 33B Encryption PK | 32B Nullifier Key Commit | 4B CRC32`), encoded as ~184 Base58 characters (typically 182–185 chars depending on leading zeros) with live CRC32 tamper detection.
   - **Real ARM Shielded Notes & Authorization:** `Resource.create()`, `Resource.encode()`/`decode()`, `resource.commitment()`, `resource.nullifier(nk)`, `deriveNonceFromNullifiers()`, `Ciphertext.encrypt()`/`decrypt()` (cryptographically rejects wrong keys), `ActionTree`, `tree.toWitness()`, `AuthoritySigningKey.authorize()`/`sign()`, and `AuthorityVerifyingKey.verify()` with canonical 33-byte compressed SEC1 keys.
2. **Real 64-Bit Chaum-Pedersen 1-of-2 Sigma OR Range Proofs (`src/core/zkPedersen.ts`):**
   - Pure BigInt `secp256k1` Jacobian projective arithmetic with Montgomery batch-inverted affine 4-bit fixed-base tables, mixed Jacobian+Affine addition, and `jEquals` zero-inversion verification.
   - Proves every note value lies in `[0, 2^64 - 1]`, **closing the negative modular wraparound inflation attack (`v1 = V_total + inflation`, `v2 = N - inflation`)** that breaks Schnorr balance proofs alone.
   - Enforces transcript `proofHash` re-verification inside both `verifyRange64` and `verifyBalanceConservation`.
3. **Unified Raw Binary SHA-256 Merkle & 7-Check ARM-Signed Auditor (`src/core/shieldEngine.ts`):**
   - Zero fake transaction hashes (all mock hexes removed).
   - **Unified Merkle Hashing:** TypeScript, Python oracle, and Solidity all compute exact 64-byte raw binary `sha256(left || right)` matching `abi.encodePacked(left, right)`.
   - Zero-leak `SHIELD_LEAF_V4` leaf binding: `armCommitment | pedersenCommitment | ciphertextHash | poolId`.
   - `verifySelectiveDisclosureReceipt()` enforces **7 checks** (including signed `issuedAtIso`): (1) Merkle root match, (2) ARM `AuthorityVerifyingKey.verify()` signature under `ShieldVaultAuditReceiptV4`, (3) full-batch Merkle leaf binding over opaque `publicLeafTuples`, (4) disclosed note Merkle inclusion + ARM `Resource.decode()` binding, (5) `secp256k1` Pedersen opening, (6) all 64-bit range proofs + transcript `proofHash`, and (7) homomorphic Fiat-Shamir Schnorr balance conservation + transcript `proofHash`.
4. **Hardened BEP-20 Custody Pool (`contracts/ShieldVaultPool.sol` & `MockBEP20USDT.sol`):**
   - Compiled via `solc 0.8.24` with **0 errors, 0 warnings** (`5,894` B init / `5,457` B runtime for pool; `1,403` B for mock BEP-20 USDT).
   - **`onlyOperator` `depositBatch` + `DuplicateMerkleRoot` rejection:** prevents permissionless root/ASP injection and overwrites.
   - **Per-batch `rootBalance[rootUsed]` isolation:** every claim decrements both `rootBalance[rootUsed]` and `poolBalance`, preventing cross-batch draining even with valid EIP-712 signatures.
   - **Strict active `associationSetRoot`:** replaces the append-only root mapping so updating the Privacy Pools clean set immediately revokes pre-sanction roots.
   - Real BEP-20 custody with balance-delta transfer check, EIP-712 `claimAuthority` signature bound in each leaf, low-`s` ECDSA check, `NullifierAlreadySpent` checked before balance checks, `ReentrancyGuard` (verified by exact `ShieldVaultPool.Reentrancy.selector`), and `onlyOperator` `anchorAuditReceipt`.
   - **Foundry (`forge test --fuzz-runs 10000 -vv`):** **11/11 PASS** (`testFuzzDepositAndClaimConservation` × 10,000 runs, unauthorized deposit, cross-batch drain, revoked ASP root, exact reentrancy selector, double-spend, front-run recipient, forged authority, sanctioned association, unauthorized anchor).
   - **Local Anvil Chain-97 E2E (`scripts/anvil_e2e.mjs`):** `PASS` (`deployPool=1,258,148`, `depositBatch=352,579`, `claimShieldedNote=131,642` gas; **6/6 hostile attacks reverted on-chain**).
5. **Honest Z3 Formal Verification (`verification/verify_shield_z3.py`):**
   - Exact 264-bit widened `BitVec` arithmetic modulo `SECP256K1_N` — **4 UNSAT Safety Proofs + 2 SAT Concrete Witnesses (6/6 Verified)**.
6. **Cross-Language Differential Oracle (`verification/differential_oracle.py`):**
   - Independent Python `secp256k1` oracle matches TypeScript across NUMS `H`, 5 Pedersen points, **all 5 × 64-bit range proofs (`320` Sigma OR bits)**, `SHIELD_LEAF_V4`, **raw binary SHA-256 Merkle root (matching Solidity)**, Schnorr balance NIZK, `+1 micro-USDT` forgery rejection, tampered range-proof scalar rejection, and reproduces the mod-N wrap attack without range proofs (`CROSS_LANGUAGE_MATCH (TS === PYTHON SECP256K1 v4.1)`).
7. **GitHub Actions Ubuntu CI (`.github/workflows/ci.yml`):**
   - Runs `solc` compile, `tsc --noEmit`, `vitest run` (`18/18`), `forge test --fuzz-runs 2000`, `node scripts/anvil_e2e.mjs`, `verify_shield_z3.py`, `export_oracle_fixture.mts` + `differential_oracle.py`, and `vite build`.

## One-Command Local Run

```bash
git clone https://github.com/dividendforensics/shieldvault-bnb.git
cd shieldvault-bnb
npm install --ignore-scripts
npm run compile:contract
npm run dev
```

## Full Verification Suite

```bash
npm run compile:contract
npm run typecheck
npm test
forge test --fuzz-runs 10000 -vv
node scripts/anvil_e2e.mjs
python verification/verify_shield_z3.py
npx tsx scripts/export_oracle_fixture.mts
python verification/differential_oracle.py
npm run build
```

## Honest Security & Chain Disclosure

- **On-Chain vs. Off-Chain Boundary:** `ShieldVaultPool.sol` enforces real BEP-20 custody, `onlyOperator` deposits, per-batch `rootBalance[rootUsed]` isolation, on-chain binary SHA-256 Merkle root computation, strict active Privacy Pools `associationSetRoot`, nullifier replay blocking, `ReentrancyGuard`, and EIP-712 `claimAuthority` signatures bound inside each leaf. Full Groth16 / RISC0 ZK withdrawal amount-binding proof verification is **not** executed on-chain yet and is performed off-chain via the `secp256k1` Pedersen + 64-bit Range Proof + Schnorr NIZK engine and ARM WASM SDK.
- **Local Anvil vs. Public BSC Testnet:** Automated contract E2E runs (`verification/anvil-e2e-report.json`) execute on a local ephemeral Anvil devchain configured with Chain ID 97 — **not** live public BSC Testnet. Deploying directly to public BSC Testnet requires a user wallet funded with tBNB via the UI deployer button; clicking `Ping Live BSC 97` queries live PublicNode BSC Testnet RPC.
- **Pay Address Wire Format:** Raw decoded Anoma Pay Addresses are strictly **135 bytes** (`PAY_ADDRESS_BYTE_LENGTH`); their Base58 string representation is typically **182–185 characters** (~184 chars).
- **Newly Built vs. Reused:** All application code, Solidity contracts, Foundry tests, Anvil E2E runner, Z3 proofs, Python differential oracle, bespoke artwork, and documentation were newly created for the BNB Chain Privacy Hackathon (Dec 2026). External open-source libraries (`@anomaorg/anoma-app-sdk`, `@anomaorg/arm-bindings`, `viem`, `react`, `zod`, `z3-solver`) are declared cleanly in `package.json` / CI.
