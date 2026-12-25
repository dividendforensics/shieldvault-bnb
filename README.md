# ShieldVault BNB v4.0

**Official `@anomaorg/anoma-app-sdk@2.0.1` Full Rust-WASM Lifecycle, 64-Bit Chaum-Pedersen Range Proofs, 7-Check ARM-Signed Selective-Disclosure Auditor & Foundry-Verified BEP-20 Custody Pool on BNB Chain**

Built fresh for the **BNB Chain Privacy Hackathon (HackQuest · Dec 2026–Jan 2027)** targeting the **AnomaPay Track ("Onchain Privacy Made Easy", $10,000)** with **Privacy Pools Association-Set Compliance** and **BNB Smart Chain Testnet (Chain ID 97)** support.

- **Live Demo:** https://dividendforensics.github.io/shieldvault-bnb/
- **Repository:** https://github.com/dividendforensics/shieldvault-bnb
- **Submission Pack:** [`docs/MUSE-SUBMISSION-PACK.md`](docs/MUSE-SUBMISSION-PACK.md)

## What Changed from v3.0 to v4.0

Every critical security and cryptographic gap caught in hostile red-team review of v3.0 has been closed in v4.0:

1. **Full Official AnomaPay Rust-WASM Lifecycle (`src/core/anomaAdapter.ts`):**
   - Runs `@anomaorg/anoma-app-sdk@2.0.1` + `@anomaorg/arm-bindings@2.0.0` (536 KB Rust-WASM) directly in the browser.
   - **CSPRNG `createUserKeyring()`** by default (zero public-name key derivation).
   - **Authentic Pay Address Codec:** 135 raw bytes (`33B Authority PK | 33B Discovery PK | 33B Encryption PK | 32B Nullifier Key Commit | 4B CRC32`), encoded as ~184 Base58 characters (typically 182–185 chars depending on leading zeros) with live CRC32 tamper detection.
   - **Real ARM Shielded Notes:** `Resource.create()`, `Resource.encode()`/`decode()`, `resource.commitment()`, `resource.nullifier(nk)`, `deriveNonceFromNullifiers()`, `Ciphertext.encrypt()`/`decrypt()` (cryptographically rejects wrong keys).
   - **Verified Action Authorization & Receipt Signing:** `ActionTree`, `tree.root()`, `tree.toWitness()`, `AuthoritySigningKey.authorize()`/`sign()`, and `AuthorityVerifyingKey.verify()` using canonical 33-byte compressed SEC1 authority public keys.
2. **Real 64-Bit Chaum-Pedersen 1-of-2 Sigma OR Range Proofs (`src/core/zkPedersen.ts`):**
   - Pure BigInt `secp256k1` Jacobian projective arithmetic with 4-bit fixed-base windowed tables (`scalarMulG`, `scalarMulH`).
   - Proves every note value lies in `[0, 2^64 - 1]`, **closing the negative modular wraparound inflation attack (`v1 = V_total + inflation`, `v2 = N - inflation`)** that breaks Schnorr balance proofs alone.
   - Interactive Tab 2 red-team demo reproduces Schnorr alone accepting the inflation attack while v4.0 64-bit Range Proof blocks it deterministically.
3. **Zero-Leak Leaves & 7-Check ARM-Signed Selective-Disclosure Auditor (`src/core/shieldEngine.ts`):**
   - Removed all fake transaction hashes (`0x5h1e1d...` / `BNB97_TX` purged).
   - Zero-leak `SHIELD_LEAF_V4` leaf binding: `armCommitment | pedersenCommitment | ciphertextHash | poolId`.
   - `verifySelectiveDisclosureReceipt()` enforces **7 checks**: (1) Merkle root match, (2) ARM `AuthorityVerifyingKey.verify()` signature under `ShieldVaultAuditReceiptV4`, (3) full-batch Merkle leaf binding over opaque `publicLeafTuples`, (4) disclosed note Merkle inclusion + ARM `Resource.decode()` binding, (5) `secp256k1` Pedersen opening (`v·G + r·H == C`), (6) all 64-bit range proofs valid, and (7) homomorphic Fiat-Shamir Schnorr balance conservation (`z·H == A + c·(sum(C_i) - V_total·G)`).
   - Blocks `SINGLE_RECIPIENT` salary forgery, `BATCH_TOTAL` swapped-commitment forgery, and untrusted `signerAuthorityPkHex` spoofing while keeping sibling notes strictly `REDACTED`.
4. **Real BEP-20 Custody Pool (`contracts/ShieldVaultPool.sol` & `MockBEP20USDT.sol`):**
   - Compiled via `solc 0.8.24` with **0 errors, 0 warnings** (`5,796` B init / `5,366` B runtime for pool; `1,403` B for mock BEP-20 USDT).
   - Real BEP-20 custody with balance-delta transfer check, on-chain binary SHA-256 Merkle root computation, on-chain Merkle + Association-Set inclusion proofs, EIP-712 `claimAuthority` signature bound in each leaf (`sha256(noteCommitment, claimAuthority)`), `NullifierAlreadySpent` checked before `InsufficientPoolBalance`, `ReentrancyGuard`, and `onlyOperator` `anchorAuditReceipt`.
   - **Foundry (`forge test --fuzz-runs 10000 -vv`):** **8/8 PASS** including `testFuzzDepositAndClaimConservation(uint64,uint64)` × 10,000 runs, double-spend revert, front-run recipient revert, forged authority revert, sanctioned association revert, unauthorized anchor revert, and reentrancy guard.
   - **Local Anvil Chain-97 E2E (`scripts/anvil_e2e.mjs`):** `PASS` (`deployPool=1,238,771` gas, `depositBatch=352,401` gas, `claimShieldedNote=126,378` gas; real BEP-20 balances `15,000` deposited → `8,500` claimed → `6,500` remaining; 3 hostile attacks reverted on-chain).
5. **Honest Z3 Formal Verification (`verification/verify_shield_z3.py`):**
   - Exact 264-bit widened `BitVec` arithmetic modulo `SECP256K1_N` (zero mislabeled SAT results).
   - **4 UNSAT Safety Proofs + 2 SAT Concrete Witnesses (6/6 Verified):**
     - `T1_MOD_N_WRAP_ATTACK_WITNESS` — `SAT (ATTACK WITNESS)` proving negative wrap breaks Schnorr alone.
     - `T2_RANGE64_ELIMINATES_WRAP` — `UNSAT (PROVED)` proving `64 * (2^64 - 1) < SECP256K1_N`.
     - `T3_U64_CONSERVATION` — `UNSAT (PROVED)` exact widened bitvector conservation.
     - `T4_NULLIFIER_SAFETY` — `UNSAT (PROVED)` nullifier double-spend impossibility.
     - `T5_ZERO_LEAK_PRIVACY_WITNESS` — `SAT (PRIVACY WITNESS)` two distinct sibling allocations matching the same disclosed view.
     - `T6_AUDITOR_LEAF_BINDING_MODEL` — `UNSAT (PROVED)` abstract model confirming full-batch leaf recomputation blocks swapped-commitment forgery.
6. **Cross-Language Differential Oracle (`verification/differential_oracle.py`):**
   - Independent Python `secp256k1` implementation verifies NUMS `H`, all 5 Pedersen commitments, **all 5 × 64-bit Chaum-Pedersen OR range proofs (`320` Sigma OR bits)**, `SHIELD_LEAF_V4` + Merkle root, Schnorr balance NIZK, `+1 micro-USDT` forgery rejection, tampered range-proof scalar rejection, and reproduces the mod-N wrap attack without range proofs (`CROSS_LANGUAGE_MATCH (TS === PYTHON SECP256K1 v4.0)`).
7. **GitHub Actions Ubuntu CI (`.github/workflows/ci.yml`):**
   - Runs `solc` compile, `tsc --noEmit`, `vitest run` (`16/16`), `forge test --fuzz-runs 2000`, `node scripts/anvil_e2e.mjs`, `verify_shield_z3.py`, `export_oracle_fixture.mts` + `differential_oracle.py`, and `vite build`.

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

- **On-Chain vs. Off-Chain Boundary:** `ShieldVaultPool.sol` enforces real BEP-20 custody, on-chain SHA-256 Merkle root computation, on-chain Merkle + Association-Set inclusion proofs, nullifier replay blocking, `ReentrancyGuard`, and EIP-712 `claimAuthority` signatures bound inside each leaf. Full Groth16 / RISC0 ZK withdrawal amount-binding proof verification is **not** executed on-chain yet and is performed off-chain via the `secp256k1` Pedersen + 64-bit Range Proof + Schnorr NIZK engine and ARM WASM SDK.
- **Local Anvil vs. Public BSC Testnet:** Automated contract E2E runs (`verification/anvil-e2e-report.json`) execute on a local ephemeral Anvil devchain configured with Chain ID 97 — **not** live public BSC Testnet. Deploying directly to public BSC Testnet requires a user wallet funded with tBNB via the UI deployer button; clicking `Ping Live BSC 97` queries live PublicNode BSC Testnet RPC.
- **Pay Address Wire Format:** Raw decoded Anoma Pay Addresses are strictly **135 bytes** (`PAY_ADDRESS_BYTE_LENGTH`); their Base58 string representation is typically **182–185 characters** (~184 chars).
- **Newly Built vs. Reused:** All application code, Solidity contracts, Foundry tests, Anvil E2E runner, Z3 proofs, Python differential oracle, bespoke artwork, and documentation were newly created for the BNB Chain Privacy Hackathon (Dec 2026). External open-source libraries (`@anomaorg/anoma-app-sdk`, `@anomaorg/arm-bindings`, `viem`, `react`, `zod`, `z3-solver`) are declared cleanly in `package.json` / CI.
