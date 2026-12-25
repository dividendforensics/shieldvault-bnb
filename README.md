# ShieldVault BNB v4.3

**Official `@anomaorg/anoma-app-sdk@2.0.1` Full Rust-WASM Lifecycle, Live AnomaPay v2 Production Quotes (`HTTP 200 OK`), 64-Bit Chaum-Pedersen Range Proofs, 7-Check ARM-Signed Auditor & Integrated 18-Decimal BEP-20 Custody Pool on BNB Chain**

Built for the **BNB Chain Privacy Hackathon (HackQuest · Deadline 2027-01-16 08:59 KST)** — **AnomaPay Track ("Onchain Privacy Made Easy", $10,000)**.

- **Live Demo:** https://dividendforensics.github.io/shieldvault-bnb/
- **Repository:** https://github.com/dividendforensics/shieldvault-bnb
- **Release:** https://github.com/dividendforensics/shieldvault-bnb/releases/tag/v4.3.0
- **Submission Pack:** [`docs/MUSE-SUBMISSION-PACK.md`](docs/MUSE-SUBMISSION-PACK.md)

## What Changed in v4.3.0

1. **Unified Browser-Engine -> 18-Decimal Contract -> Claim Integrated E2E (`scripts/integrated_e2e.mts`):**
   - Feeds a real `createShieldedBatch(...)` output (5 notes, ARM `Resource`/`Ciphertext`/`ActionTree`, 64-bit Chaum-Pedersen OR range proofs, Schnorr balance NIZK) through lossless 6->18 decimal scaling and `computeOnchainBoundLeaf` into `ShieldVaultPool.sol` deployed on local Anvil Chain-97 with 18-decimal `MockBEP20USDT18`.
   - Deposits `25,000 * 10^18` wei (`> type(uint64).max`), anchors a verified `7/7` ARM-signed selective-disclosure receipt hash, executes Elena's real `8,500 * 10^18` wei EIP-712 claim, decrypts her real ARM `Ciphertext` (`"Elena Park"`), confirms wrong-key decryption fails, and confirms 8 hostile on-chain attacks revert.
   - Executed in Ubuntu Linux CI alongside `anvil_e2e.mjs`.
2. **18-Decimal BSC Mainnet USDT Support (`contracts/ShieldVaultPool.sol`, `src/core/shieldEngine.ts`):**
   - Raised `depositBatch` cap from `type(uint64).max` (~18.44 USDT at 18 decimals) to `type(uint128).max` (supports up to `~3.4e20` 18-decimal USDT).
   - Added lossless `scaleMicroToTokenUnits` / `scaleTokenUnitsToMicro` (rejecting sub-micro fractional dust and negative inputs) and `computeOnchainBoundLeaf` / `buildOnchainDepositBundle` matching `sha256(abi.encodePacked(...))` byte-for-byte.
   - Added Foundry test `testEighteenDecimalBscUsdtBatchDepositAndClaim()` and upgraded fuzzing to `uint128` (`10,000` runs).
3. **AnomaPay v2 Live Dry Quotes Fixed (`HTTP 422` -> `HTTP 200 OK`):**
   - Fixed wire format in `scripts/anomapay_live_probe.mts` and `src/core/anomaLiveClient.ts`: `permit2Data.nonce` (Base64 32 bytes), `permit2Data.signature` (Base64 65 bytes), and `feeToken` as the BSC USDT contract address (`0x55d398326f99059ff775485246999027b3197955`).
   - Live `POST https://pay.v2.prod.heliax.app/transactions/bsc/estimate-fee` returns **`HTTP 200 OK`** (`baseFee: "0"`, `percentageFee: "0"`, `decimals: 18`) and `POST /transactions/bsc/estimate-duration` returns **`HTTP 200 OK`** (`totalResources: 2`, `estimatedTotalSeconds: ~15.8s`).
4. **Explicit Commit-and-Claim Vault & Trust Boundary Disclosure:**
   - Clearly documents `leafIndex` linkability at claim time and the operator deposit-sum trust boundary in Solidity NatSpec, UI Tab 4, README, and submission pack.

## Security Fixes Retained from v4.2.0

- `boundLeaf = sha256(abi.encodePacked(noteCommitment, claimAuthority, amount, sha256(abi.encodePacked(nullifier))))` blocks over-claim amount theft and arbitrary nullifier substitution.
- Per-leaf `spentLeaf[rootUsed][leafIndex]` and strict `verifyMerkleProof` index-bound check (`proof.length < 256 && (leafIndex >> proof.length) == 0`).
- Per-batch `rootAssociationSet[batchRoot]` prevents depositing Batch B from bricking Batch A claims, while revoking a batch's ASP root blocks stale roots for that batch.
- `anchorAuditReceipt` rejects `bytes32(0)`.

## Verification Summary (Executed Locally)

- **Solidity (`solc 0.8.24`):** `0 errors, 0 warnings` (`poolBytes=6242`, `poolDeployed=5808`, `tokenBytes=1403`, `token18Bytes=1419`).
- **Foundry:** `forge test --match-contract AuditTest -vv` (`3/3 PASS`) and `forge test --fuzz-runs 10000 -vv` (`15/15 PASS`, `uint128` fuzzing).
- **Integrated 18-Dec E2E (`scripts/integrated_e2e.mts`):** `INTEGRATED_E2E=PASS` (real `createShieldedBatch` -> `25,000 * 10^18` deposit -> `8,500 * 10^18` claim -> `7/7` receipt anchor -> ARM decrypt `"Elena Park"` -> `8/8` attacks reverted).
- **Local Anvil Chain-97 E2E (`scripts/anvil_e2e.mjs`):** `ANVIL_E2E=PASS` (`9` attack checks reverted + multi-batch non-bricking).
- **AnomaPay v2 Live Probe (`scripts/anomapay_live_probe.mts`):** `health=200`, `configuration/all=200`, `tokens/prices=200`, `estimate-fee=200`, `estimate-duration=200`, Galileo `health/add_key/sync-status/tags/nullifying-transactions=200`.
- **Vitest:** `20/20 PASS` across 4 suites (`anomaSdk`, `zkPedersen`, `shieldEngine`, `adversarial`).
- **Z3 & Cross-Language Oracle:** `verification/verify_shield_z3.py` (`4 UNSAT Safety Proofs + 2 SAT Concrete Witnesses`) and `verification/differential_oracle.py` (`CROSS_LANGUAGE_MATCH (TS === PYTHON SECP256K1 v4.3)`, `320` Sigma OR bits).
- **Ubuntu Linux CI (`.github/workflows/ci.yml`):** Runs `solc`, `typecheck`, `vitest`, `AuditTest`, Foundry fuzzing, `anvil_e2e.mjs`, `integrated_e2e.mts`, Z3, TS/Python oracle, and `vite build`.

## Honest Privacy & Network Scope Disclosure

- **Commit-and-Claim Vault (`leafIndex` Linkability):** Deposits hide individual recipients and amounts inside opaque 32-byte `boundLeaf` digests (`sha256(noteCommitment, claimAuthority, amount, sha256(nullifier))`). Withdrawals (`claimShieldedNote`) **reveal `leafIndex`, `recipient`, and `amount` publicly on-chain** via BEP-20 `Transfer` and `ShieldedNoteClaimed` events, linking each claimed leaf to its deposit batch. This is a commitment-based shielded payroll vault, not an unlinkable mixer. Full on-chain amount confidentiality requires AnomaPay's native BSC Mainnet Protocol Adapter (`0x96F77C57a9fD3C3bD9fa249dEd3D81335BFD053b`).
- **Operator Deposit-Sum & Off-Chain ZK Boundary:** `depositBatch` verifies exact BEP-20 transfer delta and isolates claims per batch via `rootBalance[rootUsed]`, while `sum(leaf amounts) == totalAmount`, 64-bit Chaum-Pedersen range proofs, Schnorr balance conservation proofs, and ARM Rust-WASM checks run off-chain. There is **no** on-chain Groth16/RISC0 ZK withdrawal verifier yet.
- **Local Anvil vs. Public BSC Testnet:** Automated EVM E2E tests execute on a local ephemeral Anvil devchain configured with Chain ID 97 — **not** live public BSC Testnet.
- **AnomaPay v2 Mainnet Transfer Blocker:** `pay.v2.prod.heliax.app` exposes **0 testnets** (`testnet: false` on all 5 chains: ethereum, base, arbitrum, bsc, monad). BSC Testnet (Chain 97) has `0` bytecode at `ProtocolAdapter`/`ERC20Forwarder`/`GenericCallForwarder`. Executing 1 real `POST /transactions/bsc` transfer requires a funded **BSC Mainnet (Chain 56)** wallet with real BNB gas, USDT/USDC, and a user Permit2 EIP-712 signature.
- **Pay Address Wire Format:** Decoded raw Anoma Pay Addresses are **135 bytes**; Base58 strings are typically **182–185 characters**.

## Commands

```bash
npm install --ignore-scripts
npm run compile:contract
npm run typecheck
npm test
forge test --match-contract AuditTest -vv
forge test --fuzz-runs 10000 -vv
node scripts/anvil_e2e.mjs
npx tsx scripts/integrated_e2e.mts
npx tsx scripts/anomapay_live_probe.mts
python verification/verify_shield_z3.py
npx tsx scripts/export_oracle_fixture.mts
python verification/differential_oracle.py
npm run build
```
