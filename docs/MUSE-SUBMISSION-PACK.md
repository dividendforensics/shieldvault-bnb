# Muse Submission Pack - ShieldVault BNB v4.2 (BNB Chain Privacy Hackathon)

> **Zero Secrets Verified:** No API keys, tokens, `.env`, private keys, or personal data included.
> **YouTube Angle Brackets Verified:** `YT_ANGLE_BRACKETS=0` (zero angle brackets in title or description).
> **Submission Status:** HOLD — Do not upload new video or submit to YouTube, X, or HackQuest until reviewed.

---

## 13-Field Muse Submission Sheet

1. **Hackathon:** BNB Chain Privacy Hackathon (HackQuest · $65,000 Prize Pool · Deadline 2027-01-16 08:59 KST / 2027-01-15 23:59 UTC)
2. **Project Name:** ShieldVault BNB v4.2
3. **Tagline (1 line EN):** Official AnomaPay Rust-WASM SDK 2.0.1 lifecycle, live AnomaPay v2 BSC Mainnet config/Galileo probe, 64-bit Chaum-Pedersen range proofs, 7-check ARM-signed auditor, and leaf-bound BEP-20 custody pool on BNB Chain.
4. **Category / Track:** AnomaPay Track — "Onchain Privacy Made Easy" ($10,000)
5. **Public Repo URL:** https://github.com/dividendforensics/shieldvault-bnb
6. **Live Demo URL:** https://dividendforensics.github.io/shieldvault-bnb/
7. **Demo Video YouTube URL:** *(HOLD — not re-recorded or uploaded yet)*
8. **Screenshots (existing v4.1 captures; not re-recorded for v4.2):**
   - `D:\Hackathons\12_BNB_Privacy_Hackathon_2027-01\screenshots\01-shield-payroll-xray.png`
   - `D:\Hackathons\12_BNB_Privacy_Hackathon_2027-01\screenshots\02-nullifier-double-spend-defense.png`
   - `D:\Hackathons\12_BNB_Privacy_Hackathon_2027-01\screenshots\03-selective-disclosure-auditor.png`
   - `D:\Hackathons\12_BNB_Privacy_Hackathon_2027-01\screenshots\04-z3-proofs-and-solidity.png`
9. **Built With Tags:** `BNB Chain`, `AnomaPay`, `@anomaorg/anoma-app-sdk 2.0.1`, `@anomaorg/arm-bindings 2.0.0`, `Rust WebAssembly`, `Privacy Pools`, `secp256k1`, `Pedersen Commitments`, `64-bit Range Proofs`, `Schnorr NIZK`, `Solidity 0.8.24`, `Foundry`, `Anvil`, `viem`, `React 19`, `TypeScript`, `Vite`, `Z3 SMT Solver`, `Python Differential Oracle`, `fast-check`, `Vitest`, `Playwright`
10. **English Description:**
    - **What it does:** ShieldVault BNB v4.2 integrates `@anomaorg/anoma-app-sdk@2.0.1` + `@anomaorg/arm-bindings@2.0.0` (536 KB Rust-WASM) for CSPRNG key generation, 135-byte raw (~184 Base58 chars) CRC32 Pay Addresses, ARM `Resource`/`Ciphertext`/`ActionTree`/`AuthorityVerifyingKey.verify()`, live probes to AnomaPay v2 production (`pay.v2.prod.heliax.app` & `galileo.v2.prod.heliax.app`), 64-bit Chaum-Pedersen 1-of-2 Sigma OR range proofs, a 7-check ARM-signed selective-disclosure auditor, unified 64-byte raw binary SHA-256 Merkle hashing (TS/Python/Solidity), and a leaf-bound BEP-20 custody pool (`ShieldVaultPool.sol`).
    - **v4.2 Security Fixes:**
      - `boundLeaf` cryptographically binds `(noteCommitment, claimAuthority, amount, sha256(nullifier))` — blocks over-claim amount theft and arbitrary nullifier reuse.
      - Per-leaf `spentLeaf[rootUsed][leafIndex]` and strict `verifyMerkleProof` index-bound check (`proof.length < 256 && (leafIndex >> proof.length) == 0`).
      - Per-batch `rootAssociationSet[batchRoot]` replaces global `associationSetRoot` overwrite so depositing Batch B never bricks Batch A.
      - `anchorAuditReceipt` rejects `bytes32(0)`.
    - **Verification:** `AuditTest` (3/3 regression tests), Foundry (`14/14` tests, `10,000` fuzz runs), local Anvil Chain-97 E2E (`9` attack checks reverted + multi-batch non-bricking), Vitest (`18/18`), Z3 (`4 UNSAT + 2 SAT`), Python/TS 320-bit differential oracle, and Ubuntu Linux CI.
11. **Honest Scope & Blockers:**
    - **On-Chain Privacy Scope:** Deposits hide individual recipients and amounts inside opaque `boundLeaf` digests; withdrawals (`claimShieldedNote`) **reveal `recipient` and `amount` publicly on-chain** via BEP-20 `Transfer` and `ShieldedNoteClaimed` events.
    - **On-Chain vs. Off-Chain ZK:** Range proofs, Schnorr balance proofs, and ARM WASM checks execute off-chain. No Groth16/RISC0 verifier is deployed on-chain yet.
    - **AnomaPay v2 Live Transfer Blocker:** `pay.v2.prod.heliax.app` exposes **0 testnets** (`testnet: false` on ethereum, base, arbitrum, bsc, monad). BSC Testnet (97) has 0 bytecode at `ProtocolAdapter`/`ERC20Forwarder`/`GenericCallForwarder`. Broadcasting 1 real `POST /transactions/bsc` transfer requires a funded BSC Mainnet (56) wallet with BNB gas, USDT/USDC, and a user Permit2 EIP-712 signature. Dry `estimate-fee` and `estimate-duration` with a dummy Permit2 signature return `422`.
    - **Local Anvil vs. Public BSC Testnet:** Automated EVM E2E tests run on local Anvil Chain-97 devchain (not live public BSC Testnet).
12. **Honest Disclosure (Reused vs. Newly Built):** All application code, Solidity contracts, Foundry/Anvil tests, Z3 proofs, Python differential oracle, bespoke artwork, and docs were built for the BNB Chain Privacy Hackathon. External SDKs are declared in `package.json`.
13. **YouTube Title & Description (Zero Angle Brackets):**
    - Title: `ShieldVault BNB v4.2 - AnomaPay Rust-WASM, 64-Bit Range Proofs and Leaf-Bound BEP-20 Pool`

## YouTube Title & Description (Strictly Zero Angle Brackets)

**Title:**
`ShieldVault BNB v4.2 - AnomaPay Rust-WASM, 64-Bit Range Proofs and Leaf-Bound BEP-20 Pool`

**Description:**
```
ShieldVault BNB v4.2 targets the BNB Chain Privacy Hackathon AnomaPay Track. It runs @anomaorg/anoma-app-sdk 2.0.1 and @anomaorg/arm-bindings 2.0.0 Rust WebAssembly in the browser, probes live AnomaPay v2 BSC Mainnet endpoints, generates 64-bit Chaum-Pedersen OR range proofs, verifies 7-check ARM-signed selective-disclosure receipts, and enforces leaf-bound amount and nullifier checks in ShieldVaultPool.sol.

Live Demo: https://dividendforensics.github.io/shieldvault-bnb/
GitHub Repo: https://github.com/dividendforensics/shieldvault-bnb

Honest Scope Note: Automated EVM tests run on a local Anvil Chain-97 devchain (not live public BSC Testnet). Deposits hide individual amounts and recipients inside opaque leaf digests, while withdrawals (claimShieldedNote) reveal recipient and amount publicly via BEP-20 Transfer events. Range and Schnorr proofs execute off-chain. AnomaPay v2 production exposes 0 testnets, so broadcasting 1 real transfer requires a funded BSC Mainnet wallet.
```
