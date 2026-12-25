/**
 * Integrated Browser-Engine -> 18-Decimal BSC Contract -> Claim E2E (ShieldVault BNB v4.3.0).
 *
 * Bridges the REAL TypeScript + Anoma ARM Rust-WASM v2.0.0 payroll engine directly to
 * ShieldVaultPool.sol deployed on a local Anvil Chain-97 devchain with 18-decimal
 * MockBEP20USDT18 (matching BSC Mainnet USDT decimals = 18):
 *   1. Runs real createShieldedBatch() (25,000 USDT DAO payroll, 5 notes, 64-bit Range Proofs,
 *      Schnorr Balance NIZK, real ARM Resource/Ciphertext/ActionTree).
 *   2. Scales amounts via lossless 6->18 decimal bridge & computes boundLeaf digests via
 *      buildOnchainDepositBundle(batch, claimAuthorities, 18) (> type(uint64).max!).
 *   3. Deposits 25,000 * 10^18 tUSDT18 into ShieldVaultPool & asserts exact on-chain Merkle root.
 *   4. Issues & verifies 7/7 ARM-signed selective-disclosure receipt, anchors hash on-chain.
 *   5. Executes Elena's real 18-decimal claim (8,500 * 10^18 tUSDT18) with EIP-712 signature.
 *   6. Decrypts Elena's real ARM Ciphertext with valid key & confirms wrong key fails.
 *   7. Executes 8 hostile on-chain attacks against the real batch & asserts ALL revert.
 *   8. Saves verification/integrated-e2e-report.json.
 */

import { spawn } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

// Node.js undici fetch() does not support file:// URLs; shim local .wasm reads.
const origFetch = globalThis.fetch;
globalThis.fetch = async (input: RequestInfo | URL, init?: RequestInit) => {
  const urlStr = input instanceof URL ? input.toString() : typeof input === "string" ? input : input.url;
  if (urlStr.startsWith("file://") && urlStr.endsWith(".wasm")) {
    const buf = fs.readFileSync(fileURLToPath(urlStr));
    return new Response(buf, { status: 200, headers: { "Content-Type": "application/wasm" } });
  }
  return origFetch(input, init);
};

import { createPublicClient, createWalletClient, http, type Hex } from "viem";
import { privateKeyToAccount } from "viem/accounts";
import { bscTestnet } from "viem/chains";
import { decryptArmNoteCiphertext, ensureAnomaWasmReady } from "../src/core/anomaAdapter";
import {
  BSC_USDT_DECIMALS,
  buildOnchainDepositBundle,
  createShieldedBatch,
  encodePayAddress,
  issueSelectiveDisclosureReceipt,
  parseUsdtToMicro,
  verifySelectiveDisclosureReceipt,
} from "../src/core/shieldEngine";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const rootDir = path.resolve(__dirname, "..");
const artifact = JSON.parse(
  fs.readFileSync(path.join(rootDir, "src", "generated", "ShieldVaultPoolArtifact.json"), "utf8")
);

const ANVIL_EXE = fs.existsSync("D:\\Tools\\foundry\\anvil.exe")
  ? "D:\\Tools\\foundry\\anvil.exe"
  : "anvil";
const PORT = 18546;
const RPC_URL = `http://127.0.0.1:${PORT}`;

// Standard public Anvil/Hardhat deterministic test keys (local ephemeral devchain ONLY)
const OPERATOR_KEY = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80" as Hex;
const AUTH_KEYS: Hex[] = [
  "0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d",
  "0x5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3fb9a804cdab365a",
  "0x7c852118294e51e653712a81e05800f419141751be58f605c371e15141b007a6",
  "0x47e179ec197488593b187f80a00eb0da91f1b9d0b13f8733639f19c30a34926a",
  "0x8b3a350cf5c34c9194ca85829a2df0ec3153be0318b5e2d3348e872092edffba",
];
const RECIPIENT_ADDR = "0x9965507D1a55bcC2695C58ba16FB37d819B0A4dc" as `0x${string}`; // Anvil #5
const ATTACKER_KEY = "0x92db14e403b83dfe3df233f83dfa3a0d7096f21ca9b0d6d6b8d88b2b4ec1564e" as Hex; // Anvil #6

function splitSig(hexSig: string) {
  const clean = hexSig.slice(2);
  const r = `0x${clean.slice(0, 64)}` as Hex;
  const s = `0x${clean.slice(64, 128)}` as Hex;
  const v = parseInt(clean.slice(128, 130), 16);
  return { v, r, s };
}

async function waitForAnvil() {
  for (let i = 0; i < 40; i++) {
    try {
      const res = await origFetch(RPC_URL, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "eth_chainId", params: [] }),
      });
      if (res.ok) return;
    } catch {}
    await new Promise((r) => setTimeout(r, 150));
  }
  throw new Error("Anvil failed to start on port 18546.");
}

async function main() {
  const wasmStatus = await ensureAnomaWasmReady();
  if (!wasmStatus.ready) {
    throw new Error(`ARM WASM failed to initialize: ${wasmStatus.error}`);
  }

  // 1. Generate REAL 25,000 USDT DAO Payroll batch via browser crypto engine
  const batch = createShieldedBatch({
    title: "Global DAO Payroll (25,000 USDT — 18-dec Integrated E2E)",
    totalBudgetMicro: parseUsdtToMicro("25000"),
    recipients: [
      { label: "Elena Park", role: "Core Protocol Lead", amountMicro: parseUsdtToMicro("8500"), payAddress: encodePayAddress() },
      { label: "Marcus Chen", role: "ZK Circuit Engineer", amountMicro: parseUsdtToMicro("7250"), payAddress: encodePayAddress() },
      { label: "Sora Tanaka", role: "Security Auditor", amountMicro: parseUsdtToMicro("5400"), payAddress: encodePayAddress() },
      { label: "Devon Brooks", role: "Design Systems", amountMicro: parseUsdtToMicro("3350"), payAddress: encodePayAddress() },
    ],
  });

  if (!batch.allRangeProofsValid) throw new Error("Range64 proofs failed on real batch!");
  if (!batch.balanceVerification.valid) throw new Error("Schnorr balance NIZK failed on real batch!");
  if (!batch.armActionAuth.verifiedByWasm) throw new Error("ARM ActionTree auth failed on real batch!");
  if (batch.notes.length !== 5) throw new Error(`Expected 5 notes (4 + change), got ${batch.notes.length}`);

  const authAccounts = AUTH_KEYS.map((k) => privateKeyToAccount(k));
  const bundle = buildOnchainDepositBundle(
    batch,
    authAccounts.map((a) => a.address),
    BSC_USDT_DECIMALS
  );

  const expectedTotal18 = 25_000n * 10n ** 18n;
  if (bundle.totalOnchainAmount !== expectedTotal18) {
    throw new Error(`Expected 25000e18 total, got ${bundle.totalOnchainAmount}`);
  }
  if (bundle.totalOnchainAmount <= (1n << 64n) - 1n) {
    throw new Error("Expected 18-decimal total to exceed uint64.max!");
  }

  // 2. Verify real 7/7 ARM-signed selective-disclosure receipt before anchoring
  const receipt = issueSelectiveDisclosureReceipt(batch, batch.notes[0].noteId, "SINGLE_RECIPIENT");
  const auditVer = verifySelectiveDisclosureReceipt(
    receipt,
    batch.merkleTree.root,
    batch.operatorAuthorityPkHex
  );
  if (!auditVer.verified || auditVer.checks.filter((c) => c.passed).length !== 7) {
    throw new Error(`Selective-disclosure audit failed: ${auditVer.summary}`);
  }
  const receiptHash = `0x${crypto.createHash("sha256").update(JSON.stringify(receipt, (_k, v) => (typeof v === "bigint" ? v.toString() : v))).digest("hex")}` as Hex;

  // 3. Boot Anvil Chain-97 and deploy MockBEP20USDT18 + ShieldVaultPool v4.3
  const anvil = spawn(ANVIL_EXE, ["--chain-id", "97", "--port", String(PORT), "--silent"], {
    stdio: "ignore",
  });

  try {
    await waitForAnvil();

    const operator = privateKeyToAccount(OPERATOR_KEY);
    const attacker = privateKeyToAccount(ATTACKER_KEY);
    const transport = http(RPC_URL);
    const pub = createPublicClient({ chain: bscTestnet, transport });
    const opWallet = createWalletClient({ account: operator, chain: bscTestnet, transport });
    const attackerWallet = createWalletClient({ account: attacker, chain: bscTestnet, transport });

    const tokRec = await pub.waitForTransactionReceipt({
      hash: await opWallet.deployContract({
        abi: artifact.mockToken18.abi,
        bytecode: artifact.mockToken18.bytecode as Hex,
      }),
    });
    const tokenAddr = tokRec.contractAddress!;
    const decimals = Number(
      await pub.readContract({
        address: tokenAddr,
        abi: artifact.mockToken18.abi,
        functionName: "decimals",
      })
    );
    if (decimals !== 18) throw new Error(`Expected 18 decimals, got ${decimals}`);

    const poolRec = await pub.waitForTransactionReceipt({
      hash: await opWallet.deployContract({
        abi: artifact.abi,
        bytecode: artifact.bytecode as Hex,
        args: [tokenAddr],
      }),
    });
    const poolAddr = poolRec.contractAddress!;

    // 4. Mint & approve 25,000 * 10^18 tUSDT18 and execute REAL depositBatch
    await pub.waitForTransactionReceipt({
      hash: await opWallet.writeContract({
        address: tokenAddr,
        abi: artifact.mockToken18.abi,
        functionName: "mint",
        args: [operator.address, bundle.totalOnchainAmount],
      }),
    });
    await pub.waitForTransactionReceipt({
      hash: await opWallet.writeContract({
        address: tokenAddr,
        abi: artifact.mockToken18.abi,
        functionName: "approve",
        args: [poolAddr, bundle.totalOnchainAmount],
      }),
    });

    const depRec = await pub.waitForTransactionReceipt({
      hash: await opWallet.writeContract({
        address: poolAddr,
        abi: artifact.abi,
        functionName: "depositBatch",
        args: [
          bundle.leaves,
          bundle.associationSetRoot,
          bundle.balanceProofHash,
          bundle.rangeProofsHash,
          bundle.armActionTreeRoot,
          bundle.totalOnchainAmount,
        ],
      }),
    });
    const onchainRoot = await pub.readContract({
      address: poolAddr,
      abi: artifact.abi,
      functionName: "merkleRoot",
    });
    if (onchainRoot !== bundle.merkleRoot) {
      throw new Error(`On-chain Merkle root mismatch: ${onchainRoot} !== ${bundle.merkleRoot}`);
    }
    const poolBalAfterDep = await pub.readContract({
      address: tokenAddr,
      abi: artifact.mockToken18.abi,
      functionName: "balanceOf",
      args: [poolAddr],
    });
    if (poolBalAfterDep !== expectedTotal18) {
      throw new Error(`Pool balance mismatch after deposit: ${poolBalAfterDep}`);
    }

    // 5. Anchor real 7/7 ARM-signed audit receipt hash on-chain
    const anchorRec = await pub.waitForTransactionReceipt({
      hash: await opWallet.writeContract({
        address: poolAddr,
        abi: artifact.abi,
        functionName: "anchorAuditReceipt",
        args: [receiptHash, bundle.merkleRoot],
      }),
    });
    if (anchorRec.status !== "success") throw new Error("anchorAuditReceipt failed!");
    const isAnchored = await pub.readContract({
      address: poolAddr,
      abi: artifact.abi,
      functionName: "anchoredReceipts",
      args: [receiptHash],
    });
    if (!isAnchored) throw new Error("Receipt hash not recorded on-chain!");

    const domain = {
      name: "ShieldVaultPool",
      version: "4",
      chainId: 97,
      verifyingContract: poolAddr,
    };
    const types = {
      ClaimNote: [
        { name: "noteCommitment", type: "bytes32" },
        { name: "nullifier", type: "bytes32" },
        { name: "recipient", type: "address" },
        { name: "amount", type: "uint256" },
        { name: "rootUsed", type: "bytes32" },
        { name: "assocRootUsed", type: "bytes32" },
      ],
    };

    async function expectTxReverts(fn: () => Promise<Hex>, label: string): Promise<boolean> {
      let reverted = false;
      try {
        const txHash = await fn();
        const rec = await pub.waitForTransactionReceipt({ hash: txHash });
        reverted = rec.status === "reverted";
      } catch {
        reverted = true;
      }
      if (!reverted) throw new Error(`${label} was NOT reverted!`);
      return true;
    }

    const item0 = bundle.claimItems[0]; // Elena Park (8,500 * 10^18)
    const item1 = bundle.claimItems[1]; // Marcus Chen (7,250 * 10^18)
    const fakeNf = `0x${crypto.createHash("sha256").update("fake-nf-integrated").digest("hex")}` as Hex;

    // 6. Execute Elena's REAL 18-decimal claim via relayer (attacker submits valid EIP-712 sig)
    const elenaSig = splitSig(
      await authAccounts[0].signTypedData({
        domain,
        types,
        primaryType: "ClaimNote",
        message: {
          noteCommitment: item0.noteCommitment,
          nullifier: item0.nullifier,
          recipient: RECIPIENT_ADDR,
          amount: item0.onchainAmount,
          rootUsed: bundle.merkleRoot,
          assocRootUsed: bundle.associationSetRoot,
        },
      })
    );
    const claimRec = await pub.waitForTransactionReceipt({
      hash: await attackerWallet.writeContract({
        address: poolAddr,
        abi: artifact.abi,
        functionName: "claimShieldedNote",
        args: [
          item0.noteCommitment,
          item0.nullifier,
          item0.claimAuthority,
          RECIPIENT_ADDR,
          item0.onchainAmount,
          bundle.merkleRoot,
          item0.merkleProof,
          BigInt(item0.leafIndex),
          bundle.associationSetRoot,
          item0.assocProof,
          BigInt(item0.assocIndex),
          elenaSig.v,
          elenaSig.r,
          elenaSig.s,
        ],
      }),
    });
    if (claimRec.status !== "success") throw new Error("Elena claim failed!");

    const recBal = await pub.readContract({
      address: tokenAddr,
      abi: artifact.mockToken18.abi,
      functionName: "balanceOf",
      args: [RECIPIENT_ADDR],
    });
    const poolBalAfterClaim = await pub.readContract({
      address: tokenAddr,
      abi: artifact.mockToken18.abi,
      functionName: "balanceOf",
      args: [poolAddr],
    });
    const expectedElena18 = 8_500n * 10n ** 18n;
    const expectedRem18 = 16_500n * 10n ** 18n;
    if (recBal !== expectedElena18 || poolBalAfterClaim !== expectedRem18) {
      throw new Error(`Unexpected 18-dec balances: rec=${recBal} pool=${poolBalAfterClaim}`);
    }

    // 7. Decrypt Elena's REAL ARM Ciphertext (and confirm wrong key throws)
    const decryptedMemo = decryptArmNoteCiphertext(
      batch.notes[0].armCiphertextHex,
      batch.notes[0].recipientEncryptionSkHex
    ) as { label?: string };
    if (decryptedMemo.label !== "Elena Park") {
      throw new Error(`Expected decrypted label 'Elena Park', got '${decryptedMemo.label}'`);
    }
    let wrongKeyRejected = false;
    try {
      decryptArmNoteCiphertext(
        batch.notes[0].armCiphertextHex,
        batch.notes[1].recipientEncryptionSkHex
      );
    } catch {
      wrongKeyRejected = true;
    }
    if (!wrongKeyRejected) throw new Error("Wrong key decrypted Elena's ARM Ciphertext!");

    // 8. Hostile on-chain attacks against the real integrated batch
    const overSig = splitSig(
      await authAccounts[1].signTypedData({
        domain,
        types,
        primaryType: "ClaimNote",
        message: {
          noteCommitment: item1.noteCommitment,
          nullifier: item1.nullifier,
          recipient: RECIPIENT_ADDR,
          amount: item1.onchainAmount + 1n,
          rootUsed: bundle.merkleRoot,
          assocRootUsed: bundle.associationSetRoot,
        },
      })
    );
    const overClaimAmountReverted = await expectTxReverts(
      () =>
        attackerWallet.writeContract({
          address: poolAddr,
          abi: artifact.abi,
          functionName: "claimShieldedNote",
          args: [
            item1.noteCommitment,
            item1.nullifier,
            item1.claimAuthority,
            RECIPIENT_ADDR,
            item1.onchainAmount + 1n,
            bundle.merkleRoot,
            item1.merkleProof,
            BigInt(item1.leafIndex),
            bundle.associationSetRoot,
            item1.assocProof,
            BigInt(item1.assocIndex),
            overSig.v,
            overSig.r,
            overSig.s,
          ],
        }),
      "Over-claim amount (+1 wei)"
    );

    const badNfSig = splitSig(
      await authAccounts[1].signTypedData({
        domain,
        types,
        primaryType: "ClaimNote",
        message: {
          noteCommitment: item1.noteCommitment,
          nullifier: fakeNf,
          recipient: RECIPIENT_ADDR,
          amount: item1.onchainAmount,
          rootUsed: bundle.merkleRoot,
          assocRootUsed: bundle.associationSetRoot,
        },
      })
    );
    const arbitraryNullifierReverted = await expectTxReverts(
      () =>
        attackerWallet.writeContract({
          address: poolAddr,
          abi: artifact.abi,
          functionName: "claimShieldedNote",
          args: [
            item1.noteCommitment,
            fakeNf,
            item1.claimAuthority,
            RECIPIENT_ADDR,
            item1.onchainAmount,
            bundle.merkleRoot,
            item1.merkleProof,
            BigInt(item1.leafIndex),
            bundle.associationSetRoot,
            item1.assocProof,
            BigInt(item1.assocIndex),
            badNfSig.v,
            badNfSig.r,
            badNfSig.s,
          ],
        }),
      "Arbitrary nullifier substitution"
    );

    const validNote1Sig = splitSig(
      await authAccounts[1].signTypedData({
        domain,
        types,
        primaryType: "ClaimNote",
        message: {
          noteCommitment: item1.noteCommitment,
          nullifier: item1.nullifier,
          recipient: RECIPIENT_ADDR,
          amount: item1.onchainAmount,
          rootUsed: bundle.merkleRoot,
          assocRootUsed: bundle.associationSetRoot,
        },
      })
    );
    const frontRunRecipientReverted = await expectTxReverts(
      () =>
        attackerWallet.writeContract({
          address: poolAddr,
          abi: artifact.abi,
          functionName: "claimShieldedNote",
          args: [
            item1.noteCommitment,
            item1.nullifier,
            item1.claimAuthority,
            attacker.address,
            item1.onchainAmount,
            bundle.merkleRoot,
            item1.merkleProof,
            BigInt(item1.leafIndex),
            bundle.associationSetRoot,
            item1.assocProof,
            BigInt(item1.assocIndex),
            validNote1Sig.v,
            validNote1Sig.r,
            validNote1Sig.s,
          ],
        }),
      "Front-run recipient swap"
    );

    const doubleSpendReplayReverted = await expectTxReverts(
      () =>
        opWallet.writeContract({
          address: poolAddr,
          abi: artifact.abi,
          functionName: "claimShieldedNote",
          args: [
            item0.noteCommitment,
            item0.nullifier,
            item0.claimAuthority,
            RECIPIENT_ADDR,
            item0.onchainAmount,
            bundle.merkleRoot,
            item0.merkleProof,
            BigInt(item0.leafIndex),
            bundle.associationSetRoot,
            item0.assocProof,
            BigInt(item0.assocIndex),
            elenaSig.v,
            elenaSig.r,
            elenaSig.s,
          ],
        }),
      "Double-spend replay"
    );

    const elenaBadNfSig = splitSig(
      await authAccounts[0].signTypedData({
        domain,
        types,
        primaryType: "ClaimNote",
        message: {
          noteCommitment: item0.noteCommitment,
          nullifier: fakeNf,
          recipient: RECIPIENT_ADDR,
          amount: item0.onchainAmount,
          rootUsed: bundle.merkleRoot,
          assocRootUsed: bundle.associationSetRoot,
        },
      })
    );
    const spentLeafDifferentNfReverted = await expectTxReverts(
      () =>
        opWallet.writeContract({
          address: poolAddr,
          abi: artifact.abi,
          functionName: "claimShieldedNote",
          args: [
            item0.noteCommitment,
            fakeNf,
            item0.claimAuthority,
            RECIPIENT_ADDR,
            item0.onchainAmount,
            bundle.merkleRoot,
            item0.merkleProof,
            BigInt(item0.leafIndex),
            bundle.associationSetRoot,
            item0.assocProof,
            BigInt(item0.assocIndex),
            elenaBadNfSig.v,
            elenaBadNfSig.r,
            elenaBadNfSig.s,
          ],
        }),
      "Spent leaf reuse with different nullifier"
    );

    const unauthorizedDepositReverted = await expectTxReverts(
      () =>
        attackerWallet.writeContract({
          address: poolAddr,
          abi: artifact.abi,
          functionName: "depositBatch",
          args: [
            [item0.boundLeaf],
            item0.boundLeaf,
            bundle.balanceProofHash,
            bundle.rangeProofsHash,
            bundle.armActionTreeRoot,
            1n,
          ],
        }),
      "Unauthorized depositBatch"
    );

    const unauthorizedAnchorReverted = await expectTxReverts(
      () =>
        attackerWallet.writeContract({
          address: poolAddr,
          abi: artifact.abi,
          functionName: "anchorAuditReceipt",
          args: [bundle.balanceProofHash, bundle.merkleRoot],
        }),
      "Unauthorized anchorAuditReceipt"
    );

    // Revoke batch ASP root and confirm pre-revocation ASP root fails for note #1
    await pub.waitForTransactionReceipt({
      hash: await opWallet.writeContract({
        address: poolAddr,
        abi: artifact.abi,
        functionName: "updateBatchAssociationSetRoot",
        args: [bundle.merkleRoot, item0.boundLeaf, "ASP-REVOKED-NOTE-1"],
      }),
    });
    const revokedAssocRootReverted = await expectTxReverts(
      () =>
        opWallet.writeContract({
          address: poolAddr,
          abi: artifact.abi,
          functionName: "claimShieldedNote",
          args: [
            item1.noteCommitment,
            item1.nullifier,
            item1.claimAuthority,
            RECIPIENT_ADDR,
            item1.onchainAmount,
            bundle.merkleRoot,
            item1.merkleProof,
            BigInt(item1.leafIndex),
            bundle.associationSetRoot,
            item1.assocProof,
            BigInt(item1.assocIndex),
            validNote1Sig.v,
            validNote1Sig.r,
            validNote1Sig.s,
          ],
        }),
      "Revoked per-batch ASP root replay"
    );

    const report = {
      status: "PASS",
      version: "4.3.0",
      environment: "Local Anvil Devchain (Chain ID 97 — 18-Decimal MockBEP20USDT18, NOT live BSC Testnet)",
      chainId: 97,
      tokenDecimals: decimals,
      batchId: batch.batchId,
      noteCount: batch.notes.length,
      merkleRoot: bundle.merkleRoot,
      armActionTreeRoot: bundle.armActionTreeRoot,
      anchoredReceiptHash: receiptHash,
      receiptVerifiedChecks: auditVer.checks.filter((c) => c.passed).length,
      armCiphertextDecryptedLabel: decryptedMemo.label,
      armWrongKeyRejected: wrongKeyRejected,
      balancesWei18: {
        totalDeposited: bundle.totalOnchainAmount.toString(),
        recipientClaimed: recBal.toString(),
        poolRemaining: poolBalAfterClaim.toString(),
      },
      gasUsed: {
        deployPool: poolRec.gasUsed.toString(),
        depositBatch: depRec.gasUsed.toString(),
        anchorAuditReceipt: anchorRec.gasUsed.toString(),
        claimShieldedNote: claimRec.gasUsed.toString(),
      },
      attacksReverted: {
        overClaimAmountReverted,
        arbitraryNullifierReverted,
        frontRunRecipientReverted,
        doubleSpendReplayReverted,
        spentLeafDifferentNfReverted,
        unauthorizedDepositReverted,
        unauthorizedAnchorReverted,
        revokedAssocRootReverted,
      },
      exceedsUint64Max: true,
    };

    const outPath = path.join(rootDir, "verification", "integrated-e2e-report.json");
    fs.writeFileSync(outPath, JSON.stringify(report, null, 2), "utf8");
    console.log(
      `INTEGRATED_E2E=PASS batch=${batch.batchId} decimals=${decimals} notes=${batch.notes.length} deposit18=${report.balancesWei18.totalDeposited} claim18=${report.balancesWei18.recipientClaimed} attacksReverted=8/8`
    );
  } finally {
    anvil.kill("SIGTERM");
  }
}

main().catch((err) => {
  console.error("INTEGRATED_E2E=FAIL", err);
  process.exit(1);
});
