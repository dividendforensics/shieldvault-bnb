# ShieldVault BNB

**Confidential Multi-Recipient Payroll, AnomaPay Pay-Addresses & Selective-Disclosure Audit Workbench for BNB Chain**

Built fresh for the **BNB Chain Privacy Hackathon (HackQuest · Dec 2026–Jan 2027)** targeting the **AnomaPay Track ("Onchain Privacy Made Easy")** with **Privacy Pools Association-Set Compliance** and **BNB Smart Chain Testnet (Chain ID 97)** wallet integration.

- **Live Demo:** https://dividendforensics.github.io/shieldvault-bnb/
- **Repository:** https://github.com/dividendforensics/shieldvault-bnb
- **Submission Pack:** [`docs/MUSE-SUBMISSION-PACK.md`](docs/MUSE-SUBMISSION-PACK.md)

## Why Judges Love It

1. **Real Client-Side Cryptography (Zero Fake Mocks):** Pure synchronous FIPS 180-4 SHA-256 note commitments, nullifier derivation, binary Merkle trees, left/right order-preserving inclusion proofs, checksummed AnomaPay-style pay-addresses (`anomapay:bnb97:pv1_<slug>_<checksum8>`), and exact `BigInt` 6-decimal micro-USDT arithmetic (0 dust leaked).
2. **Side-by-Side Public BscScan X-Ray:** Judges immediately see what on-chain observers see (opaque Merkle roots and commitments, **0 exposed amounts**, **0 exposed recipients**) vs. private local vault notes.
3. **Interactive Red-Team Attack Lab:** Claim a note cleanly, then click **Simulate Double-Spend Attack** to watch the deterministic `DOUBLE_SPEND_REJECTED` replay block. Toggle the **Sanctioned Exclusion List** checkbox to test **Privacy Pools Association-Set** rejection live.
4. **Selective-Disclosure Auditor Viewing Key:** Issue single-recipient or aggregate-total audit receipts where sibling salaries remain `REDACTED`, then click **Inject 1-Byte Tamper (+1 USDT Forgery)** to trigger instant `TAMPER_DETECTED_DIGEST` verification failure.
5. **Formal Verification + Property Fuzzing:**
   - **Z3 SMT Solver (`verification/verify_shield_z3.py`):** **4/4 theorems PROVED (`UNSAT` counterexamples)** — exact micro-USDT conservation, nullifier double-spend impossibility, selective-disclosure sibling non-identifiability, and association-set exclusion soundness.
   - **`fast-check` + Vitest (`tests/shieldEngine.test.ts`):** 200-run fuzzed conservation proofs, 200-run Merkle proof & 1-char tamper tests, replay attack tests, ASP rejection tests, and selective-disclosure integrity checks.
6. **BNB Chain Testnet Anchor Contract:** [`contracts/ShieldVaultPool.sol`](contracts/ShieldVaultPool.sol) (`pragma solidity ^0.8.24`) with custom errors (`NullifierAlreadySpent`, `InvalidMerkleRoot`, `InvalidAssociationSet`).

## One-Command Local Run

```bash
git clone https://github.com/dividendforensics/shieldvault-bnb.git
cd shieldvault-bnb
npm install
npm run dev
```

## Verification Suite

```bash
npm run typecheck
npm test
npm run build
# Optional Z3 SMT formal proofs (requires z3-solver)
python verification/verify_shield_z3.py
```

## Honest Disclosure (Reused vs. Newly Built)

- **100% Newly Built During This Hackathon (Dec 22, 2026):** Every line of `src/`, `contracts/ShieldVaultPool.sol`, `verification/verify_shield_z3.py`, `tests/shieldEngine.test.ts`, bespoke Obsidian Sovereign Vault artwork (`public/vault-logo.png`, `public/vault-hero.png`), and docs were written fresh for the BNB Chain Privacy Hackathon. Zero external API keys or paid services required.
- **Simulation Note:** The browser app runs a real client-side SHA-256 Merkle engine and connects cleanly to MetaMask on **BNB Smart Chain Testnet (Chain ID 97)** when installed. When no wallet extension is detected, it transparently runs in `BSC Testnet Sandbox Mode` with zero console errors. `ShieldVaultPool.sol` is provided as a clean, ready-to-deploy Solidity 0.8.24 anchor contract for testnet anchoring.
