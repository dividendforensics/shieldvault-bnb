# Muse Submission Pack - ShieldVault BNB v4.0 (BNB Chain Privacy Hackathon)

> **Zero Secrets Verified:** No API keys, tokens, `.env`, private keys, or personal data included.
> **YouTube Angle Brackets Verified:** `YT_ANGLE_BRACKETS=0` (zero angle brackets in title or description).

---

## 13-Field Muse Submission Sheet

1. **Hackathon:** BNB Chain Privacy Hackathon (HackQuest · $65,000 Prize Pool · Deadline 2027-01-16 08:59 KST / 2027-01-15 23:59 UTC)
2. **Project Name:** ShieldVault BNB v4.0
3. **Tagline (1 line EN):** Full AnomaPay Rust-WASM SDK 2.0.1 lifecycle, 64-bit Chaum-Pedersen range proofs blocking mod-N inflation, 7-check ARM-signed auditor, and Foundry-verified BEP-20 custody pool on BNB Chain.
4. **Category / Track:** AnomaPay Track — "Onchain Privacy Made Easy" ($10,000) · Secondary compatibility: Privacy Pools Association-Set Compliance
5. **Public Repo URL:** https://github.com/dividendforensics/shieldvault-bnb
6. **Live Demo URL:** https://dividendforensics.github.io/shieldvault-bnb/
7. **Demo Video YouTube URL:** *(Upload `D:\Hackathons\12_BNB_Privacy_Hackathon_2027-01\video\shieldvault-bnb-demo-narrated.mp4` as Public/Unlisted and paste URL here)*
8. **Screenshots (4 × 1440×900 PNG):**
   - `D:\Hackathons\12_BNB_Privacy_Hackathon_2027-01\screenshots\01-shield-payroll-xray.png`
   - `D:\Hackathons\12_BNB_Privacy_Hackathon_2027-01\screenshots\02-nullifier-double-spend-defense.png`
   - `D:\Hackathons\12_BNB_Privacy_Hackathon_2027-01\screenshots\03-selective-disclosure-auditor.png`
   - `D:\Hackathons\12_BNB_Privacy_Hackathon_2027-01\screenshots\04-z3-proofs-and-solidity.png`
9. **Built With Tags:** `BNB Chain`, `AnomaPay`, `@anomaorg/anoma-app-sdk 2.0.1`, `@anomaorg/arm-bindings 2.0.0`, `Rust WebAssembly`, `Privacy Pools`, `secp256k1`, `Pedersen Commitments`, `64-bit Range Proofs`, `Schnorr NIZK`, `Solidity 0.8.24`, `Foundry`, `Anvil`, `viem`, `React 19`, `TypeScript`, `Vite`, `Z3 SMT Solver`, `Python Differential Oracle`, `fast-check`, `Vitest`, `Playwright`
10. **English Description:**
    - **Inspiration:** DAOs and Web3 teams paying contributors on BNB Chain in USDT should never have to expose every salary on BscScan — yet accountants and compliance reviewers need mathematical proof that treasury totals conserve, negative-value wraparound attacks are impossible, and funds originate from non-sanctioned deposits.
    - **What it does:** ShieldVault BNB v4.0 executes the full official AnomaPay Rust-WASM SDK 2.0.1 lifecycle directly in the browser: CSPRNG key generation (`createUserKeyring()`), 135-byte raw (~184 Base58 chars) CRC32 Pay Addresses, ARM `Resource.create`/`encode`/`decode`/`commitment`/`nullifier`, `Ciphertext.encrypt`/`decrypt` (cryptographically rejecting wrong keys), `ActionTree`, `AuthoritySigningKey.authorize`/`sign`, and `AuthorityVerifyingKey.verify()` with canonical 33-byte compressed SEC1 keys. Every payout note carries a real `secp256k1` Pedersen commitment AND a **64-bit Chaum-Pedersen 1-of-2 Sigma OR range proof** proving the value lies in `[0, 2^64 - 1]`, closing the negative modular wraparound attack that breaks Schnorr balance proofs alone. Receipts pass an independent **7-check ARM-signed selective-disclosure auditor** over opaque `publicLeafTuples` (`SHIELD_LEAF_V4`) while sibling salaries remain strictly `REDACTED`. On the EVM side, `ShieldVaultPool.sol` implements real BEP-20 custody with on-chain binary SHA-256 Merkle roots, EIP-712 `claimAuthority` binding, nullifier replay blocking, `ReentrancyGuard`, and `onlyOperator` audit anchoring.
    - **How we built it:**
      - `src/core/anomaAdapter.ts`: Full `@anomaorg/anoma-app-sdk@2.0.1` + `@anomaorg/arm-bindings@2.0.0` (536 KB Rust-WASM) lifecycle with CSPRNG defaults and canonical 33-byte SEC1 authority verification.
      - `src/core/zkPedersen.ts`: Pure BigInt `secp256k1` Jacobian projective arithmetic with 4-bit fixed-base windowed tables, Pedersen commitments, Fiat-Shamir Schnorr balance NIZK, and 64-bit Chaum-Pedersen 1-of-2 Sigma OR range proofs.
      - `src/core/shieldEngine.ts`: Zero fake TX hashes, zero-leak `SHIELD_LEAF_V4` binding (`armCommitment|pedersenCommitment|ciphertextHash|poolId`), and 7-check ARM-signed selective-disclosure verification blocking single-recipient salary forgery, batch-total commitment swapping, and untrusted authority spoofing.
      - `contracts/ShieldVaultPool.sol` & `contracts/MockBEP20USDT.sol`: Compiled via `solc 0.8.24` (`0 errors, 0 warnings`, `5,796 B` init / `5,366 B` runtime). Verified by Foundry (`8/8 PASS`, `10,000` fuzz runs) and local Anvil Chain-97 E2E (`deploy=1,238,771`, `deposit=352,401`, `claim=126,378` gas; real BEP-20 balance movement and 3 reverted hostile attacks).
      - `verification/verify_shield_z3.py`: Honest Z3 `BitVec(264)` exact mod-`SECP256K1_N` proofs — **4 UNSAT Safety Proofs + 2 SAT Concrete Witnesses (6/6 Verified)**.
      - `verification/differential_oracle.py`: Independent Python `secp256k1` differential oracle confirming `CROSS_LANGUAGE_MATCH (TS === PYTHON SECP256K1 v4.0)` across NUMS `H`, 5 Pedersen points, **all 5 × 64-bit range proofs (320 Sigma OR bits)**, `SHIELD_LEAF_V4`, Merkle root, Schnorr NIZK, and negative wrap/tamper rejection.
      - `.github/workflows/ci.yml`: Full Ubuntu Linux CI pipeline running Solidity compile, TypeScript check, Vitest (`16/16`), Foundry fuzzing, Anvil E2E, Z3 proofs, TS/Python oracle, and Vite build.
    - **Challenges:** Diagnosing the `@anomaorg/arm-bindings` 33-byte compressed vs 65-byte uncompressed SEC1 mismatch (`AuthorityVerifyingKey.toBytes()` emits 65B while `new AuthorityVerifyingKey()` expects 33B), optimizing pure BigInt 64-bit Chaum-Pedersen OR proofs with fixed-base windowed tables for responsive browser execution, eliminating every fake TX hash and v3.0 wraparound weakness, and making on-chain Merkle + EIP-712 + `ReentrancyGuard` tests pass cleanly under 10,000 Foundry fuzz runs.
    - **Accomplishments:** Upgraded ShieldVault BNB from v3.0 to v4.0 with full real ARM Rust-WASM lifecycle, 64-bit range proofs closing mod-N inflation, 7-check ARM-signed auditor, honest Z3 `4 UNSAT + 2 SAT`, 320-bit cross-language oracle parity, `8/8` Foundry tests (10,000 fuzz runs), local Anvil Chain-97 BEP-20 E2E PASS, `16/16` Vitest tests, zero-error Playwright desktop/mobile QA, and narrated 1080p MP4 demo.
    - **What's next:** Move on-chain verification from EIP-712 claimAuthority + Merkle + ASP custody to on-chain Groth16 / RISC0 ZK amount-binding proofs, integrate live AnomaPay solver endpoints, and deploy to funded public BSC Testnet & Mainnet.
11. **Judge Test Steps:**
    1. Open https://dividendforensics.github.io/shieldvault-bnb/ (no wallet or API key required; wait for the badge to flip to **ARM WASM v2.0.0 READY**).
    2. Click **Ping Live BSC 97** in the top bar to query real live BNB Smart Chain Testnet block height and gas price.
    3. On **Tab 1 (Shield & ARM WASM)**, inspect the CSPRNG batch, click **Decrypt Note #1 (Valid Key)** (`ARM Ciphertext.decrypt() SUCCESS`) and **Decrypt Note #1 (Wrong Key)** (`REJECTED`), trace a leaf on the SVG Merkle tree, and test the **135-byte Pay-Address Inspector** (**Tamper 1 Char** then **Restore**).
    4. On **Tab 2 (Nullifier & Red-Team Lab)**, click **Claim Note (Local)**, **Double-Spend Attack** (`DOUBLE_SPEND_REJECTED`), **Mod-N Inflation Attack** (shows Schnorr alone `FOOLED!` while v4.0 64-bit Range Proof `BLOCKED!`), and toggle the sanctioned exclusion checkbox (`SANCTIONED_DEPOSIT_REJECTED`).
    5. On **Tab 3 (7-Check Signed Auditor)**, verify **VERIFIED (7/7)** and `REDACTED` siblings, click **Forge Salary (+1 USDT Tamper)** (`FORGERY CAUGHT`), restore with **Issue Authentic ARM-Signed Receipt**, and switch to **Scope: Aggregate Batch Total Only** (`ALL INDIVIDUALS REDACTED`).
    6. On **Tab 4 (Z3, Oracle & Foundry EVM)**, inspect **4 UNSAT Safety Proofs + 2 SAT Concrete Witnesses**, **320 Sigma OR bits** `TS === Python` oracle match, and the **Anvil Chain-97 BEP-20 E2E report** + Solidity 0.8.24 contract source and `viem` deployer button.
12. **Honest Disclosure (Reused vs. Newly Built):**
    - **Reused existing IP:** None (0% reused prior product code).
    - **100% Newly Built for BNB Chain Privacy Hackathon (Dec 2026):** Application UI, ARM Rust-WASM adapter, `secp256k1` Pedersen/Range64/Schnorr engine, 7-check auditor, `ShieldVaultPool.sol`, Foundry fuzz tests, Anvil E2E runner, Z3 proofs, Python differential oracle, bespoke artwork, docs, and demo video.
13. **Honest Disclosure (Scope & Limitations):**
    - Local Anvil Chain-97 E2E (`verification/anvil-e2e-report.json`) verifies real BEP-20 custody on an ephemeral local devchain with Chain ID 97 — **not** live public BSC Testnet. Deploying to live public BSC Testnet requires a funded tBNB wallet via the UI button.
    - Full Groth16 / RISC0 ZK withdrawal amount-binding proof verification is **not** executed on-chain yet; `ShieldVaultPool.sol` verifies real BEP-20 custody, on-chain SHA-256 Merkle root, Merkle + ASP inclusion proofs, nullifier replay protection, `ReentrancyGuard`, and EIP-712 `claimAuthority` signatures bound inside each leaf.
    - All Range64/Schnorr/ARM signatures execute genuinely off-chain in the browser/WASM and are cross-verified in Python and Z3. Zero fake TX hashes exist in v4.0.

---

## Ready-to-Post X / Twitter Launch Post

> Introducing **ShieldVault BNB v4.0** for the BNB Chain Privacy Hackathon (AnomaPay x Privacy Pools):
>
> - Full official @anomaorg/anoma-app-sdk 2.0.1 + ARM Rust-WASM 2.0.0 lifecycle (CSPRNG, Resource, Ciphertext.decrypt, ActionTree, AuthorityVerifyingKey.verify)
> - Real 64-bit Chaum-Pedersen OR range proofs blocking mod-N negative-wrap inflation attacks
> - 7-check ARM-signed selective-disclosure auditor over zero-leak SHIELD_LEAF_V4 leaves
> - Real BEP-20 custody pool: solc 0.8.24 (0 warnings), Foundry 8/8 (10,000 fuzz runs), local Anvil Chain-97 E2E PASS
> - Honest Z3 BitVec(264) 4 UNSAT + 2 SAT + Python == TS 320-bit oracle
>
> Live demo (no wallet needed): https://dividendforensics.github.io/shieldvault-bnb/
> Code: https://github.com/dividendforensics/shieldvault-bnb
>
> #BNBChain #BNBChainPrivacy #AnomaPay #HackQuest

---

## YouTube Title & Description (Strictly Zero Angle Brackets)

**Title:**
`ShieldVault BNB v4.0 - AnomaPay Rust-WASM, 64-Bit Range Proofs and BEP-20 Pool`

**Description:**
```
ShieldVault BNB v4.0 is built for the BNB Chain Privacy Hackathon on HackQuest (AnomaPay Track and Privacy Pools Association Sets). It executes the full official @anomaorg/anoma-app-sdk 2.0.1 and @anomaorg/arm-bindings 2.0.0 Rust WebAssembly lifecycle directly in the browser, paired with 64-bit Chaum-Pedersen OR range proofs, a 7-check ARM-signed selective-disclosure auditor, and a Foundry-verified BEP-20 custody pool.

Live Demo: https://dividendforensics.github.io/shieldvault-bnb/
GitHub Repo: https://github.com/dividendforensics/shieldvault-bnb

Chapters:
00:00 Overview - ShieldVault BNB v4.0 and Live ARM Rust-WASM 2.0.0
00:15 Tab 1 - CSPRNG Batch, ARM Ciphertext Decrypt, Merkle Tree and 135-Byte CRC32 Pay Address
00:34 Tab 2 - Nullifier Double-Spend Defense, ASP Exclusion and Mod-N Inflation Attack Blocked by Range64
00:52 Tab 3 - 7-Check ARM-Signed Selective-Disclosure Auditor and Salary Forgery Detection
01:09 Tab 4 - Honest Z3 (4 UNSAT + 2 SAT), 320-Bit Python/TS Oracle and Foundry/Anvil Chain-97 BEP-20 Pool

Honest Note: Automated EVM end-to-end tests run on a local Anvil Chain-97 devchain (not live public BSC Testnet). On-chain custody verifies BEP-20 transfers, SHA-256 Merkle roots, association-set inclusion, nullifiers, ReentrancyGuard, and EIP-712 claim signatures; 64-bit range and Schnorr balance proofs execute off-chain in TypeScript/WASM and are cross-verified in Python.
```
