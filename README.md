# ShieldVault BNB v4.2

**Official `@anomaorg/anoma-app-sdk@2.0.1` Full Rust-WASM Lifecycle, Live AnomaPay v2 Production Endpoint Probe (BSC Mainnet Chain 56), 64-Bit Chaum-Pedersen Range Proofs, 7-Check ARM-Signed Auditor & Leaf-Bound BEP-20 Custody Pool on BNB Chain**

Built for the **BNB Chain Privacy Hackathon (HackQuest · Deadline 2027-01-16 08:59 KST)** — **AnomaPay Track ("Onchain Privacy Made Easy", $10,000)**.

- **Live Demo:** https://dividendforensics.github.io/shieldvault-bnb/
- **Repository:** https://github.com/dividendforensics/shieldvault-bnb
- **Release:** https://github.com/dividendforensics/shieldvault-bnb/releases/tag/v4.2.0
- **Submission Pack:** [`docs/MUSE-SUBMISSION-PACK.md`](docs/MUSE-SUBMISSION-PACK.md)

## Security Fixes in v4.2.0 (Closing v4.1.0 External Audit P0 & P1 Findings)

1. **Leaf-Bound Payout Amount & Nullifier Hash (`contracts/ShieldVaultPool.sol`):**
   - `boundLeaf = sha256(abi.encodePacked(noteCommitment, claimAuthority, amount, sha256(abi.encodePacked(nullifier))))`
   - Prevents an authorized caller from self-signing a larger `amount` than committed (`testAttack_1_OverClaimReverts` -> reverts `InvalidMerkleProof`).
   - Prevents spending the same leaf with arbitrary substitute nullifiers (`testAttack_2_ArbitraryNullifierDoubleSpendReverts` -> reverts `InvalidMerkleProof` before claim, `LeafAlreadyClaimed` after claim).
2. **Per-Leaf Replay Tracking & Strict Merkle Index Bounds:**
   - Added `mapping(bytes32 => mapping(uint256 => bool)) public spentLeaf;` checked and set alongside `nullifiers[nullifier]`.
   - `verifyMerkleProof` rejects `proof.length >= 256 || (leafIndex >> proof.length) != 0`.
3. **Per-Batch Association-Set Root (`rootAssociationSet[batchRoot]`):**
   - Replaced global `associationSetRoot` overwrite with per-batch mapping `rootAssociationSet[computedRoot] = newAssociationRoot` and `updateBatchAssociationSetRoot(batchRoot, newAssociationSetRoot, cleanSetId)`.
   - Depositing Batch B no longer bricks Batch A claims (`testAttack_3_MultiBatchDoesNotBrickPriorBatch`), while revoking a batch's ASP root blocks stale roots for that batch.
4. **Live AnomaPay v2 Production Integration (`src/core/anomaLiveClient.ts`, `scripts/anomapay_live_probe.mts`):**
   - Connects to the live services discovered from `https://anomapay.app/enter`: `https://pay.v2.prod.heliax.app` (`200 OK`, v2.8.1, `transactions_enabled: true`) and `https://galileo.v2.prod.heliax.app` (`200 OK`, live BSC Chain 56 indexing).
   - Verified `POST /add_key`, `GET /sync-status`, `GET /tags`, `POST /nullifying-transactions`, `GET /configuration/all`, and `GET /tokens/prices` return `200 OK`.
   - **Blocker for 1 real AnomaPay broadcast:** `pay.v2.prod.heliax.app` exposes **0 testnets** (`testnet: false` on all 5 chains: ethereum, base, arbitrum, bsc, monad), and BSC Testnet (Chain 97) has `0` bytecode at `ProtocolAdapter`/`ERC20Forwarder`/`GenericCallForwarder`. Executing 1 real `POST /transactions/bsc` transfer requires a funded **BSC Mainnet (Chain 56)** wallet with real BNB gas, USDT/USDC, and a user Permit2 EIP-712 signature.

## Verification Components

- **Smart Contract (`contracts/ShieldVaultPool.sol`):** `solc 0.8.24` (`0 errors, 0 warnings`), `onlyOperator` `depositBatch`, `DuplicateMerkleRoot`, per-batch `rootBalance[rootUsed]`, per-batch `rootAssociationSet[rootUsed]`, leaf-bound `(noteCommitment, claimAuthority, amount, sha256(nullifier))`, `spentLeaf[rootUsed][leafIndex]`, low-`s` EIP-712 signature, `ReentrancyGuard`, `anchorAuditReceipt` non-zero check.
- **Foundry Tests:** `forge test --match-contract AuditTest -vv` (`3/3` regression tests verifying attacks revert and multi-batch claims succeed) and `forge test --fuzz-runs 10000 -vv` (`14/14` tests including 10,000 fuzz runs).
- **Local Anvil Chain-97 E2E (`scripts/anvil_e2e.mjs`):** `ANVIL_E2E=PASS` with real BEP-20 custody movement, Batch B non-bricking check, and 9 hostile attack checks reverted on-chain.
- **Client Cryptography (`src/core/anomaAdapter.ts`, `zkPedersen.ts`, `shieldEngine.ts`):** `@anomaorg/anoma-app-sdk@2.0.1` + `@anomaorg/arm-bindings@2.0.0` Rust-WASM full lifecycle (`Resource`, `Ciphertext.encrypt`/`decrypt`, `ActionTree`, `AuthorityVerifyingKey.verify`), CSPRNG defaults, 64-bit Chaum-Pedersen 1-of-2 Sigma OR range proofs, Fiat-Shamir Schnorr balance NIZK, 7-check ARM-signed auditor, unified 64-byte raw binary SHA-256 Merkle hashing matching Solidity `abi.encodePacked`.
- **Z3 & Cross-Language Oracle:** `verification/verify_shield_z3.py` (`4 UNSAT Safety Proofs + 2 SAT Concrete Witnesses`) and `verification/differential_oracle.py` (`CROSS_LANGUAGE_MATCH (TS === PYTHON SECP256K1 v4.2)`, `320` Sigma OR bits, raw binary SHA-256 Merkle matching Solidity).
- **Vitest:** `18/18 PASS` across 4 suites (`anomaSdk`, `zkPedersen`, `shieldEngine`, `adversarial`).
- **Ubuntu Linux CI (`.github/workflows/ci.yml`):** Runs `solc`, `typecheck`, `vitest`, `AuditTest`, Foundry fuzzing, Anvil E2E, Z3, TS/Python oracle, and `vite build`.

## Honest Privacy & Network Scope Disclosure

- **On-Chain Privacy Scope:** Deposits hide individual recipients and amounts inside opaque 32-byte `boundLeaf` digests (`sha256(noteCommitment, claimAuthority, amount, sha256(nullifier))`). Withdrawals (`claimShieldedNote`) **reveal `recipient` and `amount` publicly on-chain** via BEP-20 `Transfer` and `ShieldedNoteClaimed` events. Full on-chain amount confidentiality requires AnomaPay's native BSC Mainnet Protocol Adapter (`0x96F77C57a9fD3C3bD9fa249dEd3D81335BFD053b`).
- **On-Chain vs. Off-Chain Verification:** 64-bit Chaum-Pedersen range proofs, Schnorr balance conservation proofs, and ARM Rust-WASM checks run off-chain in TypeScript/WASM and are cross-verified in Python. There is **no** on-chain Groth16/RISC0 ZK withdrawal verifier yet.
- **Local Anvil vs. Public BSC Testnet:** Automated EVM E2E tests execute on a local ephemeral Anvil devchain configured with Chain ID 97 — **not** live public BSC Testnet.
- **AnomaPay v2 Dry Quote Status:** Live `GET` endpoints and Galileo Indexer `POST /add_key` / `POST /nullifying-transactions` return `200 OK`; dry `POST /transactions/bsc/estimate-fee` and `/estimate-duration` with a dummy Permit2 signature return `422 {"message":"error processing request"}`.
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
npx tsx scripts/anomapay_live_probe.mts
python verification/verify_shield_z3.py
npx tsx scripts/export_oracle_fixture.mts
python verification/differential_oracle.py
npm run build
```
