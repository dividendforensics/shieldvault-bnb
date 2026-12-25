/**
 * Local Anvil (Chain ID 97) Real BEP-20 End-to-End Verification Script.
 * Boots D:\Tools\foundry\anvil.exe, deploys MockBEP20USDT + ShieldVaultPool v4.1
 * via viem, executes real deposits, valid EIP-712 claim, and proves 6 hostile
 * attacks revert on-chain. Saves verification/anvil-e2e-report.json.
 */

import { spawn } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  createPublicClient,
  createWalletClient,
  encodePacked,
  http,
  sha256,
} from "viem";
import { privateKeyToAccount } from "viem/accounts";
import { bscTestnet } from "viem/chains";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const rootDir = path.resolve(__dirname, "..");
const artifact = JSON.parse(
  fs.readFileSync(path.join(rootDir, "src", "generated", "ShieldVaultPoolArtifact.json"), "utf8")
);

const ANVIL_EXE = fs.existsSync("D:\\Tools\\foundry\\anvil.exe")
  ? "D:\\Tools\\foundry\\anvil.exe"
  : "anvil";
const PORT = 18545;
const RPC_URL = `http://127.0.0.1:${PORT}`;

// Standard public Anvil/Hardhat deterministic test keys (local ephemeral devchain ONLY)
const OPERATOR_KEY = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80";
const CLAIM_AUTH_0_KEY = "0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d";
const CLAIM_AUTH_1_KEY = "0x5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3fb9a804cdab365a";
const RECIPIENT_ADDR = "0x90F79bf6EB2c4f870365E785982E1f101E93b906"; // Anvil #3
const ATTACKER_KEY = "0x47e179ec197488593b187f80a00eb0da91f1b9d0b13f8733639f19c30a34926a"; // Anvil #4 (distinct from recipient!)

function splitSig(hexSig) {
  const clean = hexSig.slice(2);
  const r = `0x${clean.slice(0, 64)}`;
  const s = `0x${clean.slice(64, 128)}`;
  const v = parseInt(clean.slice(128, 130), 16);
  return { v, r, s };
}

async function waitForAnvil() {
  for (let i = 0; i < 40; i++) {
    try {
      const res = await fetch(RPC_URL, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "eth_chainId", params: [] }),
      });
      if (res.ok) return;
    } catch {}
    await new Promise((r) => setTimeout(r, 150));
  }
  throw new Error("Anvil failed to start.");
}

async function main() {
  const anvil = spawn(ANVIL_EXE, ["--chain-id", "97", "--port", String(PORT), "--silent"], {
    stdio: "ignore",
  });

  try {
    await waitForAnvil();

    const operator = privateKeyToAccount(OPERATOR_KEY);
    const auth0 = privateKeyToAccount(CLAIM_AUTH_0_KEY);
    const auth1 = privateKeyToAccount(CLAIM_AUTH_1_KEY);
    const attacker = privateKeyToAccount(ATTACKER_KEY);

    const transport = http(RPC_URL);
    const pub = createPublicClient({ chain: bscTestnet, transport });
    const wallet = createWalletClient({ account: operator, chain: bscTestnet, transport });
    const attackerWallet = createWalletClient({ account: attacker, chain: bscTestnet, transport });

    // 1. Deploy MockBEP20USDT
    const tokTx = await wallet.deployContract({
      abi: artifact.mockToken.abi,
      bytecode: artifact.mockToken.bytecode,
    });
    const tokRec = await pub.waitForTransactionReceipt({ hash: tokTx });
    const tokenAddr = tokRec.contractAddress;

    // 2. Deploy ShieldVaultPool v4.0
    const poolTx = await wallet.deployContract({
      abi: artifact.abi,
      bytecode: artifact.bytecode,
      args: [tokenAddr],
    });
    const poolRec = await pub.waitForTransactionReceipt({ hash: poolTx });
    const poolAddr = poolRec.contractAddress;

    // 3. Mint & Approve real BEP-20 tUSDT
    const totalDeposit = 15_000_000_000n; // 15,000 tUSDT
    const claimAmt = 8_500_000_000n; // 8,500 tUSDT
    await pub.waitForTransactionReceipt({
      hash: await wallet.writeContract({
        address: tokenAddr,
        abi: artifact.mockToken.abi,
        functionName: "mint",
        args: [operator.address, totalDeposit],
      }),
    });
    await pub.waitForTransactionReceipt({
      hash: await wallet.writeContract({
        address: tokenAddr,
        abi: artifact.mockToken.abi,
        functionName: "approve",
        args: [poolAddr, totalDeposit],
      }),
    });

    // 4. Deposit batch (leaf0 clean, leaf1 clean in pool; test clean root with leaf0 only for sanctioned demo)
    const note0 = `0x${crypto.createHash("sha256").update("anvil-note-0").digest("hex")}`;
    const note1 = `0x${crypto.createHash("sha256").update("anvil-note-1").digest("hex")}`;
    const nf0 = `0x${crypto.createHash("sha256").update("anvil-nf-0").digest("hex")}`;
    const leaf0 = sha256(encodePacked(["bytes32", "address"], [note0, auth0.address]));
    const leaf1 = sha256(encodePacked(["bytes32", "address"], [note1, auth1.address]));
    const expectedRoot = sha256(encodePacked(["bytes32", "bytes32"], [leaf0, leaf1]));
    const balProofHash = `0x${crypto.createHash("sha256").update("bal-v4").digest("hex")}`;
    const rangeProofHash = `0x${crypto.createHash("sha256").update("range-v4").digest("hex")}`;
    const armRoot = `0x${crypto.createHash("sha256").update("arm-v4").digest("hex")}`;

    const depHash = await wallet.writeContract({
      address: poolAddr,
      abi: artifact.abi,
      functionName: "depositBatch",
      args: [[leaf0, leaf1], expectedRoot, balProofHash, rangeProofHash, armRoot, totalDeposit],
    });
    const depRec = await pub.waitForTransactionReceipt({ hash: depHash });
    const onchainRoot = await pub.readContract({
      address: poolAddr,
      abi: artifact.abi,
      functionName: "merkleRoot",
    });
    if (onchainRoot !== expectedRoot) {
      throw new Error(`On-chain root mismatch: ${onchainRoot} != ${expectedRoot}`);
    }

    // 5. Sign valid EIP-712 ClaimNote as claimAuthority (auth0)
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
    const sigHex = await auth0.signTypedData({
      domain,
      types,
      primaryType: "ClaimNote",
      message: {
        noteCommitment: note0,
        nullifier: nf0,
        recipient: RECIPIENT_ADDR,
        amount: claimAmt,
        rootUsed: expectedRoot,
        assocRootUsed: expectedRoot,
      },
    });
    const { v, r, s } = splitSig(sigHex);

    async function expectTxReverts(fn, label) {
      let reverted = false;
      try {
        const txHash = await fn();
        const rec = await pub.waitForTransactionReceipt({ hash: txHash });
        reverted = rec.status === "reverted";
      } catch {
        reverted = true;
      }
      if (!reverted) throw new Error(`${label} was NOT reverted!`);
      return reverted;
    }

    // 6. Attack #1: Front-run recipient swap MUST revert
    const frontRunReverted = await expectTxReverts(
      () =>
        attackerWallet.writeContract({
          address: poolAddr,
          abi: artifact.abi,
          functionName: "claimShieldedNote",
          args: [note0, nf0, auth0.address, attacker.address, claimAmt, expectedRoot, [leaf1], 0n, expectedRoot, [leaf1], 0n, v, r, s],
        }),
      "Front-run attack"
    );

    // 7. Legitimate claim moves real BEP-20 tokens to RECIPIENT_ADDR
    const claimHash = await attackerWallet.writeContract({
      address: poolAddr,
      abi: artifact.abi,
      functionName: "claimShieldedNote",
      args: [note0, nf0, auth0.address, RECIPIENT_ADDR, claimAmt, expectedRoot, [leaf1], 0n, expectedRoot, [leaf1], 0n, v, r, s],
    });
    const claimRec = await pub.waitForTransactionReceipt({ hash: claimHash });
    if (claimRec.status !== "success") throw new Error("Legitimate claim failed!");

    // 8. Attack #2: Double-spend replay MUST revert
    const doubleSpendReverted = await expectTxReverts(
      () =>
        wallet.writeContract({
          address: poolAddr,
          abi: artifact.abi,
          functionName: "claimShieldedNote",
          args: [note0, nf0, auth0.address, RECIPIENT_ADDR, claimAmt, expectedRoot, [leaf1], 0n, expectedRoot, [leaf1], 0n, v, r, s],
        }),
      "Double-spend replay"
    );

    // 9. Attack #3: Unauthorized anchorAuditReceipt MUST revert
    const unauthAnchorReverted = await expectTxReverts(
      () =>
        attackerWallet.writeContract({
          address: poolAddr,
          abi: artifact.abi,
          functionName: "anchorAuditReceipt",
          args: [balProofHash, expectedRoot],
        }),
      "Unauthorized anchorAuditReceipt"
    );

    // 10. Attack #4: Unauthorized depositBatch (1 micro-USDT pool-drain exploit) MUST revert
    await pub.waitForTransactionReceipt({
      hash: await wallet.writeContract({
        address: tokenAddr,
        abi: artifact.mockToken.abi,
        functionName: "mint",
        args: [attacker.address, 1n],
      }),
    });
    await pub.waitForTransactionReceipt({
      hash: await attackerWallet.writeContract({
        address: tokenAddr,
        abi: artifact.mockToken.abi,
        functionName: "approve",
        args: [poolAddr, 1n],
      }),
    });
    const evilLeaf = sha256(encodePacked(["bytes32", "address"], [note0, attacker.address]));
    const unauthDepositReverted = await expectTxReverts(
      () =>
        attackerWallet.writeContract({
          address: poolAddr,
          abi: artifact.abi,
          functionName: "depositBatch",
          args: [[evilLeaf], evilLeaf, balProofHash, rangeProofHash, armRoot, 1n],
        }),
      "Unauthorized depositBatch"
    );

    // 11. Attack #5: Cross-batch rootBalance drain MUST revert
    const batch2Amt = 1_000n;
    await pub.waitForTransactionReceipt({
      hash: await wallet.writeContract({
        address: tokenAddr,
        abi: artifact.mockToken.abi,
        functionName: "mint",
        args: [operator.address, batch2Amt],
      }),
    });
    await pub.waitForTransactionReceipt({
      hash: await wallet.writeContract({
        address: tokenAddr,
        abi: artifact.mockToken.abi,
        functionName: "approve",
        args: [poolAddr, batch2Amt],
      }),
    });
    const noteB = `0x${crypto.createHash("sha256").update("anvil-note-b").digest("hex")}`;
    const nfB = `0x${crypto.createHash("sha256").update("anvil-nf-b").digest("hex")}`;
    const leafB = sha256(encodePacked(["bytes32", "address"], [noteB, auth0.address]));
    const dep2Rec = await pub.waitForTransactionReceipt({
      hash: await wallet.writeContract({
        address: poolAddr,
        abi: artifact.abi,
        functionName: "depositBatch",
        args: [[leafB], leafB, balProofHash, rangeProofHash, armRoot, batch2Amt],
      }),
    });
    if (dep2Rec.status !== "success") throw new Error("Batch 2 deposit failed!");
    const overClaimSig = await auth0.signTypedData({
      domain,
      types,
      primaryType: "ClaimNote",
      message: {
        noteCommitment: noteB,
        nullifier: nfB,
        recipient: RECIPIENT_ADDR,
        amount: 2_000n,
        rootUsed: leafB,
        assocRootUsed: leafB,
      },
    });
    const overSig = splitSig(overClaimSig);
    const crossBatchDrainReverted = await expectTxReverts(
      () =>
        wallet.writeContract({
          address: poolAddr,
          abi: artifact.abi,
          functionName: "claimShieldedNote",
          args: [noteB, nfB, auth0.address, RECIPIENT_ADDR, 2_000n, leafB, [], 0n, leafB, [], 0n, overSig.v, overSig.r, overSig.s],
        }),
      "Cross-batch rootBalance drain"
    );

    // 12. Attack #6: Revoked pre-sanction association root replay MUST revert
    const updRec = await pub.waitForTransactionReceipt({
      hash: await wallet.writeContract({
        address: poolAddr,
        abi: artifact.abi,
        functionName: "updateAssociationSetRoot",
        args: [leaf1, "ASP-POST-SANCTION"],
      }),
    });
    if (updRec.status !== "success") throw new Error("ASP root update failed!");
    const staleSig = await auth0.signTypedData({
      domain,
      types,
      primaryType: "ClaimNote",
      message: {
        noteCommitment: noteB,
        nullifier: nfB,
        recipient: RECIPIENT_ADDR,
        amount: 500n,
        rootUsed: leafB,
        assocRootUsed: leafB,
      },
    });
    const staleS = splitSig(staleSig);
    const revokedAssocRootReverted = await expectTxReverts(
      () =>
        wallet.writeContract({
          address: poolAddr,
          abi: artifact.abi,
          functionName: "claimShieldedNote",
          args: [noteB, nfB, auth0.address, RECIPIENT_ADDR, 500n, leafB, [], 0n, leafB, [], 0n, staleS.v, staleS.r, staleS.s],
        }),
      "Revoked association root replay"
    );

    // 13. Check real BEP-20 balances
    const poolBal = await pub.readContract({
      address: tokenAddr,
      abi: artifact.mockToken.abi,
      functionName: "balanceOf",
      args: [poolAddr],
    });
    const recBal = await pub.readContract({
      address: tokenAddr,
      abi: artifact.mockToken.abi,
      functionName: "balanceOf",
      args: [RECIPIENT_ADDR],
    });
    const expectedPoolBal = totalDeposit + batch2Amt - claimAmt;
    if (poolBal !== expectedPoolBal || recBal !== claimAmt) {
      throw new Error(`Unexpected balances: pool=${poolBal} expected=${expectedPoolBal} recipient=${recBal}`);
    }

    const report = {
      status: "PASS",
      environment: "Local Anvil Devchain (Chain ID 97 — NOT live public BSC Testnet)",
      chainId: 97,
      contracts: {
        mockBEP20USDT: tokenAddr,
        shieldVaultPool: poolAddr,
      },
      gasUsed: {
        deployPool: poolRec.gasUsed.toString(),
        depositBatch: depRec.gasUsed.toString(),
        claimShieldedNote: claimRec.gasUsed.toString(),
      },
      balancesMicroUsdt: {
        totalDeposited: (totalDeposit + batch2Amt).toString(),
        recipientClaimed: recBal.toString(),
        poolRemaining: poolBal.toString(),
      },
      checks: {
        onchainMerkleRootMatched: true,
        realBEP20CustodyMoved: true,
        frontRunRecipientReverted: frontRunReverted,
        doubleSpendReplayReverted: doubleSpendReverted,
        unauthorizedAnchorReverted: unauthAnchorReverted,
        unauthorizedDepositReverted: unauthDepositReverted,
        crossBatchDrainReverted: crossBatchDrainReverted,
        revokedAssocRootReverted: revokedAssocRootReverted,
      },
      merkleRoot: onchainRoot,
    };

    const outPath = path.join(rootDir, "verification", "anvil-e2e-report.json");
    fs.writeFileSync(outPath, JSON.stringify(report, null, 2), "utf8");
    console.log("ANVIL_E2E=PASS", `poolGas=${report.gasUsed.deployPool}`, `depositGas=${report.gasUsed.depositBatch}`, `claimGas=${report.gasUsed.claimShieldedNote}`);
  } finally {
    anvil.kill("SIGTERM");
  }
}

main().catch((err) => {
  console.error("ANVIL_E2E=FAIL", err);
  process.exit(1);
});
