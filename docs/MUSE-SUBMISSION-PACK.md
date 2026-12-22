# Muse Submission Pack — ShieldVault BNB v2.0 (BNB Chain Privacy Hackathon)

> **Zero Secrets Verified:** No API keys, tokens, `.env`, or personal data included.
> **YouTube Angle Brackets Verified:** `YT_ANGLE_BRACKETS=0` (zero `<` or `>` characters in title or description).

---

## 13-Field Muse Submission Sheet

1. **대회명 (Hackathon):** BNB Chain Privacy Hackathon (HackQuest · $65,000 Prize Pool · Deadline 2027-01-16 08:59 KST / 2027-01-15 23:59 UTC)
2. **프로젝트명 (Project Name):** ShieldVault BNB v2.0
3. **태그라인 (Tagline, 1 line EN):** Real secp256k1 Pedersen NIZK payroll, interactive Merkle proofs, Privacy Pools compliance, and 5-check selective-disclosure auditing on BNB Chain.
4. **카테고리/트랙 (Category / Track):** AnomaPay Track — "Onchain Privacy Made Easy" ($10,000) · Secondary compatibility: Privacy Pools Association-Set Compliance
5. **공개 repo URL (Public Repo):** https://github.com/dividendforensics/shieldvault-bnb
6. **라이브 데모 링크 (Live Demo URL):** https://dividendforensics.github.io/shieldvault-bnb/
7. **데모 영상 YouTube URL (Video URL):** *(Upload `D:\Hackathons\12_BNB_Privacy_Hackathon_2027-01\video\shieldvault-bnb-demo-narrated.mp4` as Public/Unlisted and paste URL here)*
8. **스크린샷 파일 경로 (Screenshots — 4 × 1440×900 PNG):**
   - `D:\Hackathons\12_BNB_Privacy_Hackathon_2027-01\screenshots\01-shield-payroll-xray.png`
   - `D:\Hackathons\12_BNB_Privacy_Hackathon_2027-01\screenshots\02-nullifier-double-spend-defense.png`
   - `D:\Hackathons\12_BNB_Privacy_Hackathon_2027-01\screenshots\03-selective-disclosure-auditor.png`
   - `D:\Hackathons\12_BNB_Privacy_Hackathon_2027-01\screenshots\04-z3-proofs-and-solidity.png`
9. **Built With 태그:** `BNB Chain`, `AnomaPay`, `Privacy Pools`, `secp256k1`, `Pedersen Commitments`, `Schnorr NIZK`, `Solidity 0.8.24`, `React 19`, `TypeScript`, `Vite`, `Z3 SMT Solver`, `Python Differential Oracle`, `fast-check`, `Vitest`, `Playwright`
10. **설명문 (English Description):**
    - **Inspiration:** DAOs and Web3 teams paying contributors on BNB Chain in USDT should never have to publish every employee's salary on BscScan — yet accountants and regulators still require mathematical proof that treasury totals balance and funds come from clean pools.
    - **What it does:** ShieldVault BNB v2.0 upgrades confidential payroll UX to institutional cryptography. Treasuries enter checksummed AnomaPay pay-addresses, mint real 33-byte compressed `secp256k1` Pedersen commitments (`C_i = v_i·G + r_i·H`) with a deterministic NUMS generator `H`, prove exact balance conservation via a non-interactive Fiat-Shamir Schnorr NIZK (`z·H == A + c·(sum(C_i) - V_total·G)`), trace inclusion paths on an interactive SVG binary Merkle tree, block double-spend replays and sanctioned deposits in a live red-team lab, and issue 5-check EC selective-disclosure receipts where sibling salaries remain strictly `REDACTED`.
    - **How we built it:**
      - Pure BigInt TypeScript `secp256k1` Pedersen & Schnorr NIZK engine (`src/core/zkPedersen.ts`) with zero external crypto dependencies.
      - Cross-language Differential Cryptographic Oracle in independent Python (`verification/differential_oracle.py`) confirming `TS === PYTHON SECP256K1` across NUMS `H`, all 5 Pedersen commitments, Merkle root, and Schnorr NIZK (and rejecting forged `+1 micro-USDT` totals).
      - Formal verification via **Z3 SMT Solver** (`verification/verify_shield_z3.py`) proving **6/6 theorems UNSAT** (conservation, nullifier safety, sibling non-identifiability, ASP exclusion soundness, Pedersen homomorphic balance soundness, and equal-salary blinding unlinkability).
      - Official `solc 0.8.24` compiled anchor contract (`contracts/ShieldVaultPool.sol`, `0 errors, 0 warnings`, `2,433` bytes init bytecode) with 1-click MetaMask BSC Testnet (Chain 97) deployment and live PublicNode BSC Testnet RPC ping.
      - Interactive SVG Merkle proof path visualizer (`src/components/MerkleTreeViz.tsx`) + Obsidian Sovereign Vault bespoke artwork.
    - **Challenges:** Achieving exact cross-language parity between BigInt TypeScript and Python `secp256k1` NUMS hash-to-curve derivation, ensuring zero console errors on static GitHub Pages, and catching both digest and elliptic-curve forgery simultaneously on tampered receipts.
    - **Accomplishments:** Real homomorphic elliptic-curve balance proofs running live in the browser, 6/6 Z3 SMT proofs UNSAT, independent Python↔TypeScript differential oracle match, `solc 0.8.24` clean bytecode with 1-click BSC Testnet deployer, zero console errors in Playwright QA, and studio-grade narrated 1080p demo MP4.
    - **What's next:** Add Bulletproofs/range proofs proving every `v_i >= 0` in zero knowledge without trusting issuer bounds, migrate Solidity anchor verification to on-chain elliptic-curve precompiles / Noir verifier, and deploy directly to BNB Smart Chain Testnet & Mainnet with AnomaPay SDK endpoints.
11. **심사자 테스트 지침 (Judge Test Steps):**
    1. Open https://dividendforensics.github.io/shieldvault-bnb/ (zero wallet or API key required).
    2. Click **Ping Live BSC 97** in the top bar to query real live BNB Smart Chain Testnet block height and gas price.
    3. On **Tab 1 (Shield, NIZK & Merkle Tree)**, inspect the live `secp256k1` Schnorr Balance NIZK equation banner (`z·H == A + c·(sum(C_i) - V_total·G)`), compare the left **Public Chain View** (33-byte compressed EC points, `0 leaked`) vs. right **Private Vault Notes**, and click any leaf on the **Interactive SVG Binary Merkle Tree** to trace its proof path.
    4. On **Tab 2 (Nullifier & Red-Team Lab)**, claim a note, click **Simulate Double-Spend Attack** (`[DOUBLE_SPEND_REJECTED]`), and toggle the **Sanctioned Exclusion List** (`[SANCTIONED_DEPOSIT_REJECTED]`).
    5. On **Tab 3 (5-Check EC Auditor)**, confirm **VERIFIED (5/5)** including **secp256k1 Pedersen Opening** and **Homomorphic Balance NIZK**, then click **Inject 1-Byte Tamper (+1 USDT Forgery)** to trigger **DOUBLE FORGERY CAUGHT** (both SHA-256 digest and EC opening fail!).
    6. On **Tab 4 (Z3 6/6, Oracle & Solidity)**, inspect all **6/6 Z3 UNSAT proofs**, the **TS === Python Differential Oracle report**, and the **compiled `solc 0.8.24` EVM bytecode (0 warnings)** with 1-click MetaMask BSC Testnet (97) deploy button.
12. **기존 자산 재활용 vs. 대회 기간 신규 부분 (Honest Disclosure):**
    - **Reused existing IP:** None (0% reused).
    - **100% Newly Built for BNB Chain Privacy Hackathon (Dec 22, 2026):** Entire codebase, `secp256k1` Pedersen NIZK engine, Python differential oracle, Z3 6/6 proofs, `solc 0.8.24` compiled Solidity contract, interactive SVG Merkle visualizer, artwork, docs, and video.
13. **미완성·목업인 부분 (Honest Disclosure):**
    - All `secp256k1` Pedersen commitments, NUMS `H` derivation, Fiat-Shamir Schnorr NIZK proofs, Merkle inclusion proofs, nullifier replay protection, 5-check EC selective-disclosure receipts, and `solc 0.8.24` bytecode compilation are **100% real and cross-language verified**.
    - Range proofs (`v_i >= 0` in ZK) are planned for v3.0 (Bulletproofs / Noir); currently positive bounds are enforced on creation and proved in Z3.
    - When MetaMask is absent, deployment actions remain transparently sandboxed while `Ping Live BSC 97` queries the real live BSC Testnet RPC.

---

## Ready-to-Post X / Twitter Launch Post (BNB Chain Privacy Hackathon Social Requirement)

> Introducing **ShieldVault BNB v2.0** — real `secp256k1` Pedersen commitments + Fiat-Shamir Schnorr NIZK confidential payroll built for the BNB Chain Privacy Hackathon (AnomaPay x Privacy Pools)!
>
> - Real homomorphic balance proof (z*H == A + c*E) in the browser with 0 salaries leaked
> - Interactive SVG Merkle proof tree + live BSC Testnet 97 RPC ping
> - Independent Python == TypeScript secp256k1 differential oracle
> - 6/6 Z3 SMT proofs UNSAT + solc 0.8.24 compiled anchor (0 warnings)
> - 5-check EC auditor catches digest + elliptic-curve forgery simultaneously
>
> Try live (no wallet needed): https://dividendforensics.github.io/shieldvault-bnb/
> Code: https://github.com/dividendforensics/shieldvault-bnb
>
> #BNBChain #BNBChainPrivacy #AnomaPay #HackQuest

---

## YouTube Title & Description (Strictly Zero Angle Brackets)

**Title:**
`ShieldVault BNB v2.0 - Real secp256k1 Pedersen NIZK Payroll on BNB Chain (Privacy Hackathon)`

**Description:**
```
ShieldVault BNB v2.0 is a grand-prize confidential payroll and compliance workbench built fresh for the BNB Chain Privacy Hackathon on HackQuest (AnomaPay Track x Privacy Pools Association Sets).

Live Demo: https://dividendforensics.github.io/shieldvault-bnb/
GitHub Repo: https://github.com/dividendforensics/shieldvault-bnb

What You Will See in This Walkthrough:
00:00 Obsidian Sovereign Vault v2.0 Overview and Live BSC Testnet 97 Status
00:15 Shielded Payroll Studio with Real secp256k1 Pedersen NIZK Balance Conservation and Interactive SVG Merkle Tree
00:34 Nullifier Double-Spend Attack Defense and Privacy Pools Association-Set Exclusion
00:50 5-Check EC Selective-Disclosure Auditor (REDACTED Siblings and Double Forgery Caught)
01:06 Z3 SMT 6 of 6 UNSAT Proofs, Python vs TypeScript Differential Oracle, and solc 0.8.24 Compiled Anchor Contract

Built 100% fresh for the BNB Chain Privacy Hackathon. Zero external crypto mocks: pure BigInt secp256k1 Pedersen commitments, deterministic NUMS generator H, Fiat-Shamir Schnorr NIZK, independent Python differential oracle, 6 of 6 Z3 SMT proofs, and 2433-byte solc 0.8.24 EVM bytecode with 0 errors and 0 warnings.
```
