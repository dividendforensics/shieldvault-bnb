# Muse Submission Pack - ShieldVault BNB v4.3 (BNB Chain Privacy Hackathon)

> **Zero Secrets Verified:** No API keys, tokens, `.env`, private keys, or personal data included.
> **YouTube Angle Brackets Verified:** `YT_ANGLE_BRACKETS=0` (zero angle brackets in title or description).
> **Submission Status:** Ready for 대표님 review — do not auto-submit to YouTube, X, or HackQuest without explicit approval.

---

## 13-Field Muse Submission Sheet

1. **Hackathon:** BNB Chain Privacy Hackathon (HackQuest · $65,000 Prize Pool · Deadline 2027-01-16 08:59 KST / 2027-01-15 23:59 UTC)
2. **Project Name:** ShieldVault BNB v4.3
3. **Tagline (1 line EN):** Official AnomaPay Rust-WASM SDK 2.0.1 lifecycle, live AnomaPay v2 HTTP 200 BSC quotes, 64-bit Chaum-Pedersen range proofs, 7-check ARM-signed auditor, and integrated 18-decimal BEP-20 custody pool on BNB Chain.
4. **Category / Track:** AnomaPay Track — "Onchain Privacy Made Easy" ($10,000)
5. **Public Repo URL:** https://github.com/dividendforensics/shieldvault-bnb
6. **Live Demo URL:** https://dividendforensics.github.io/shieldvault-bnb/
7. **Demo Video YouTube URL:** *(Local file ready after v4.3 recording — awaiting 대표님 upload approval)*
8. **Screenshots (v4.3 live captures):**
   - `D:\Hackathons\12_BNB_Privacy_Hackathon_2027-01\screenshots\01-shield-payroll-xray.png`
   - `D:\Hackathons\12_BNB_Privacy_Hackathon_2027-01\screenshots\02-nullifier-double-spend-defense.png`
   - `D:\Hackathons\12_BNB_Privacy_Hackathon_2027-01\screenshots\03-selective-disclosure-auditor.png`
   - `D:\Hackathons\12_BNB_Privacy_Hackathon_2027-01\screenshots\04-z3-proofs-and-solidity.png`
9. **Built With Tags:** `BNB Chain`, `AnomaPay`, `@anomaorg/anoma-app-sdk 2.0.1`, `@anomaorg/arm-bindings 2.0.0`, `Rust WebAssembly`, `Privacy Pools`, `secp256k1`, `Pedersen Commitments`, `64-bit Range Proofs`, `Schnorr NIZK`, `Solidity 0.8.24`, `Foundry`, `Anvil`, `viem`, `React 19`, `TypeScript`, `Vite`, `Z3 SMT Solver`, `Python Differential Oracle`, `fast-check`, `Vitest`, `Playwright`
10. **English Description:**
    - **What it does:** ShieldVault BNB v4.3 integrates `@anomaorg/anoma-app-sdk@2.0.1` + `@anomaorg/arm-bindings@2.0.0` (536 KB Rust-WASM) for CSPRNG key generation, 135-byte raw (~184 Base58 chars) CRC32 Pay Addresses, ARM `Resource`/`Ciphertext`/`ActionTree`/`AuthorityVerifyingKey.verify()`, live probes and HTTP 200 dry quotes to AnomaPay v2 production (`pay.v2.prod.heliax.app` & `galileo.v2.prod.heliax.app`), 64-bit Chaum-Pedersen 1-of-2 Sigma OR range proofs, a 7-check ARM-signed selective-disclosure auditor, unified 64-byte raw binary SHA-256 Merkle hashing (TS/Python/Solidity), lossless 6/18-decimal BSC USDT scaling, and a leaf-bound BEP-20 custody pool (`ShieldVaultPool.sol`, `uint128` cap).
    - **v4.3 Upgrades:**
      - Unified browser-to-contract 18-decimal E2E (`scripts/integrated_e2e.mts`): real `createShieldedBatch` -> `buildOnchainDepositBundle(..., 18)` -> `25,000 * 10^18` wei deposit (`> type(uint64).max`) -> `7/7` receipt anchor -> `8,500 * 10^18` wei claim -> ARM `Ciphertext.decrypt()` `"Elena Park"` -> `8/8` hostile attacks reverted.
      - AnomaPay v2 dry quotes fixed (`HTTP 422` -> `HTTP 200 OK`) via Base64 32-byte `nonce`, Base64 65-byte `signature`, and `feeToken` contract address (`0x55d398326f99059ff775485246999027b3197955`).
      - Raised `depositBatch` cap from `type(uint64).max` to `type(uint128).max` and upgraded Foundry fuzzing to `uint128`.
    - **Verification:** `AuditTest` (`3/3`), Foundry (`15/15`, `10,000` `uint128` fuzz runs), `integrated_e2e.mts` (`PASS`), `anvil_e2e.mjs` (`PASS`), `anomapay_live_probe.mts` (all `HTTP 200`), Vitest (`20/20`), Z3 (`4 UNSAT + 2 SAT`), Python/TS 320-bit differential oracle, and Ubuntu Linux CI.
11. **Honest Scope & Blockers:**
    - **Commit-and-Claim Vault (`leafIndex` Linkability):** Deposits hide individual recipients and amounts inside opaque `boundLeaf` digests; withdrawals (`claimShieldedNote`) **reveal `leafIndex`, `recipient`, and `amount` publicly on-chain** via BEP-20 `Transfer` and `ShieldedNoteClaimed` events. This is a commitment-based shielded payroll vault, not an unlinkable mixer.
    - **Operator Deposit-Sum & Off-Chain ZK Boundary:** `depositBatch` enforces exact BEP-20 transfer delta and per-batch `rootBalance[rootUsed]`, while `sum(leaf amounts) == totalAmount`, 64-bit range proofs, Schnorr balance proofs, and ARM WASM checks execute off-chain. No Groth16/RISC0 verifier is deployed on-chain yet.
    - **AnomaPay v2 Live Transfer Blocker:** `pay.v2.prod.heliax.app` exposes **0 testnets** (`testnet: false` on ethereum, base, arbitrum, bsc, monad). BSC Testnet (97) has 0 bytecode at `ProtocolAdapter`/`ERC20Forwarder`/`GenericCallForwarder`. Broadcasting 1 real `POST /transactions/bsc` transfer requires a funded BSC Mainnet (56) wallet with BNB gas, USDT/USDC, and a user Permit2 EIP-712 signature.
    - **Local Anvil vs. Public BSC Testnet:** Automated EVM E2E tests run on local Anvil Chain-97 devchain (not live public BSC Testnet).
12. **Honest Disclosure (Reused vs. Newly Built):** All application code, Solidity contracts, Foundry/Anvil/integrated E2E tests, Z3 proofs, Python differential oracle, bespoke artwork, and docs were built for the BNB Chain Privacy Hackathon. External SDKs are declared in `package.json`.
13. **YouTube Title & Description (Zero Angle Brackets):**
    - Title: `ShieldVault BNB v4.3 - AnomaPay Rust-WASM, 18-Dec Integrated E2E and Live v2 Quotes`

## YouTube Title & Description (Strictly Zero Angle Brackets)

**Title:**
`ShieldVault BNB v4.3 - AnomaPay Rust-WASM, 18-Dec Integrated E2E and Live v2 Quotes`

**Description:**
```
ShieldVault BNB v4.3 targets the BNB Chain Privacy Hackathon AnomaPay Track. It runs @anomaorg/anoma-app-sdk 2.0.1 and @anomaorg/arm-bindings 2.0.0 Rust WebAssembly in the browser, gets live HTTP 200 fee and duration quotes from AnomaPay v2 BSC Mainnet endpoints, generates 64-bit Chaum-Pedersen OR range proofs, verifies 7-check ARM-signed selective-disclosure receipts, and bridges real browser-generated batches directly into ShieldVaultPool.sol with 18-decimal BEP-20 custody on local Anvil Chain-97.

Live Demo: https://dividendforensics.github.io/shieldvault-bnb/
GitHub Repo: https://github.com/dividendforensics/shieldvault-bnb

Honest Scope Note: Automated EVM tests run on a local Anvil Chain-97 devchain (not live public BSC Testnet). Deposits hide individual amounts and recipients inside opaque leaf digests, while withdrawals (claimShieldedNote) reveal leafIndex, recipient, and amount publicly via BEP-20 Transfer events (commit-and-claim vault, not an unlinkable mixer). Operator deposit-sum, range, and Schnorr proofs execute off-chain. AnomaPay v2 production exposes 0 testnets, so broadcasting 1 real transfer requires a funded BSC Mainnet wallet.
```
