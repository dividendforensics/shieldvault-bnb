import { createHash } from "node:crypto";
import fs from "node:fs";
import { fileURLToPath } from "node:url";
import { beforeAll, describe, expect, it } from "vitest";
import { encodePacked, sha256 as viemSha256 } from "viem";
import {
  createRandomUserKeyring,
  decryptArmNoteCiphertext,
  ensureAnomaWasmReady,
  verifyArmActionSignature,
} from "../src/core/anomaAdapter";
import {
  BSC_USDT_DECIMALS,
  buildOnchainDepositBundle,
  computeOnchainBoundLeaf,
  createShieldedBatch,
  encodePayAddress,
  hashPair,
  issueSelectiveDisclosureReceipt,
  parseUsdtToMicro,
  scaleMicroToTokenUnits,
  scaleTokenUnitsToMicro,
  verifySelectiveDisclosureReceipt,
} from "../src/core/shieldEngine";
import {
  SECP256K1_N,
  modN,
  pedersenCommit,
  proveBalanceConservation,
  verifyBalanceConservation,
  verifyRange64,
} from "../src/core/zkPedersen";

beforeAll(async () => {
  const origFetch = globalThis.fetch;
  globalThis.fetch = async (input: RequestInfo | URL, init?: RequestInit) => {
    const urlStr = input instanceof URL ? input.toString() : typeof input === "string" ? input : input.url;
    if (urlStr.startsWith("file://") && urlStr.endsWith(".wasm")) {
      const buf = fs.readFileSync(fileURLToPath(urlStr));
      return new Response(buf, { status: 200, headers: { "Content-Type": "application/wasm" } });
    }
    return origFetch(input, init);
  };
  await ensureAnomaWasmReady();
});

describe("Adversarial Hostile Red-Team Suite (v4.0 — Blocks ALL Prior Audit Exploits)", () => {
  it("1. Demonstrates mod-N negative-value inflation breaks Schnorr alone, and is BLOCKED by 64-bit Range Proof", () => {
    const totalBudget = 25_000_000_000n;
    const inflation = 1_000_000_000_000n; // +1M USDT out of thin air
    const v1 = totalBudget + inflation;
    const v2 = SECP256K1_N - inflation; // negative wrap mod N
    const r1 = 1234567n;
    const r2 = 7654321n;
    const c1 = pedersenCommit(v1, r1).compressedHex;
    const c2 = pedersenCommit(v2, r2).compressedHex;
    const root = "11".repeat(32);

    // Without range proofs, Schnorr balance check ALONE accepts this wraparound!
    const fakeProof = proveBalanceConservation([c1, c2], totalBudget, [r1, r2], root);
    expect(verifyBalanceConservation([c1, c2], totalBudget, root, fakeProof).valid).toBe(true);

    // With v4.0 64-bit Range Proof check, forging a valid range proof for v2 = N - inflation is rejected!
    const batch = createShieldedBatch({
      title: "Baseline",
      totalBudgetMicro: totalBudget,
      recipients: [
        { label: "Alice", role: "Lead", amountMicro: totalBudget, payAddress: encodePayAddress() },
      ],
    });
    const stolenProof = batch.notes[0].rangeProof;
    expect(verifyRange64(c2, stolenProof, batch.notes[0].rangeProofContextHex).valid).toBe(false);
  });

  it("2. Blocks SINGLE_RECIPIENT salary forgery even when attacker substitutes opening & fake key", () => {
    const batch = createShieldedBatch({
      title: "Payroll",
      totalBudgetMicro: parseUsdtToMicro("10000"),
      recipients: [
        { label: "Elena", role: "Lead", amountMicro: parseUsdtToMicro("6000"), payAddress: encodePayAddress() },
        { label: "Sora", role: "Audit", amountMicro: parseUsdtToMicro("4000"), payAddress: encodePayAddress() },
      ],
    });
    const receipt = issueSelectiveDisclosureReceipt(batch, batch.notes[0].noteId, "SINGLE_RECIPIENT");
    const attackerFakeScalar = 999999n;
    const forgedAmt = 100_000_000n;
    const forgedC = pedersenCommit(forgedAmt, attackerFakeScalar).compressedHex;

    const forged = structuredClone(receipt);
    forged.disclosedAmountMicro = forgedAmt.toString();
    forged.disclosedPedersenCommitment = forgedC;
    forged.disclosedBlindingScalarHex = attackerFakeScalar.toString(16).padStart(64, "0");

    const res = verifySelectiveDisclosureReceipt(forged, batch.merkleTree.root, batch.operatorAuthorityPkHex);
    expect(res.verified).toBe(false);
    // Check 2 (ARM signature) AND Check 4 (Merkle leaf binding) MUST fail!
    expect(res.checks[1].passed).toBe(false);
    expect(res.checks[3].passed).toBe(false);
  });

  it("3. Blocks BATCH_TOTAL swapped-commitment forgery (unlinked to publishedMerkleRoot)", () => {
    const batch = createShieldedBatch({
      title: "Payroll",
      totalBudgetMicro: parseUsdtToMicro("10000"),
      recipients: [
        { label: "Elena", role: "Lead", amountMicro: parseUsdtToMicro("6000"), payAddress: encodePayAddress() },
        { label: "Sora", role: "Audit", amountMicro: parseUsdtToMicro("4000"), payAddress: encodePayAddress() },
      ],
    });
    const receipt = issueSelectiveDisclosureReceipt(batch, null, "BATCH_TOTAL");
    const fakeTotal = 500_000_000n;
    const rFake = 424242n;
    const fakeC = pedersenCommit(fakeTotal, rFake).compressedHex;
    const fakeBal = proveBalanceConservation([fakeC], fakeTotal, [rFake], batch.merkleTree.root);

    const forged = structuredClone(receipt);
    forged.disclosedAmountMicro = fakeTotal.toString();
    forged.batchTotalBudgetMicro = fakeTotal.toString();
    forged.batchPedersenCommitments = [fakeC];
    forged.batchBalanceProof = fakeBal;

    const res = verifySelectiveDisclosureReceipt(forged, batch.merkleTree.root, batch.operatorAuthorityPkHex);
    expect(res.verified).toBe(false);
    expect(res.checks[1].passed).toBe(false); // ARM sig fails
    expect(res.checks[2].passed).toBe(false); // Full-batch Merkle leaf binding fails!
  });

  it("4. Blocks untrusted signerAuthorityPkHex spoofing", () => {
    const batch = createShieldedBatch({
      title: "Payroll",
      totalBudgetMicro: parseUsdtToMicro("5000"),
      recipients: [
        { label: "Elena", role: "Lead", amountMicro: parseUsdtToMicro("5000"), payAddress: encodePayAddress() },
      ],
    });
    const receipt = issueSelectiveDisclosureReceipt(batch, batch.notes[0].noteId, "SINGLE_RECIPIENT");
    const otherOperator = createRandomUserKeyring();
    const otherPkHex = Buffer.from(otherOperator.authorityKeyPair.publicKey).toString("hex");
    const res = verifySelectiveDisclosureReceipt(receipt, batch.merkleTree.root, otherPkHex);
    expect(res.verified).toBe(false);
    expect(res.code).toBe("TAMPER_DETECTED_SIGNATURE");
  });

  it("5. Blocks wrong-key ARM Ciphertext decryption & tampered ActionTree verification", () => {
    const batch = createShieldedBatch({
      title: "Payroll",
      totalBudgetMicro: parseUsdtToMicro("5000"),
      recipients: [
        { label: "Elena", role: "Lead", amountMicro: parseUsdtToMicro("3000"), payAddress: encodePayAddress() },
        { label: "Marcus", role: "ZK", amountMicro: parseUsdtToMicro("2000"), payAddress: encodePayAddress() },
      ],
    });
    expect(() =>
      decryptArmNoteCiphertext(batch.notes[0].armCiphertextHex, batch.notes[1].recipientEncryptionSkHex)
    ).toThrow();

    const tags = [
      ...batch.notes.map((n) => n.armNullifier),
      ...batch.notes.map((n) => n.armCommitment),
    ];
    expect(
      verifyArmActionSignature(tags, batch.armActionAuth.signatureHex, batch.operatorAuthorityPkHex)
    ).toBe(true);
    expect(
      verifyArmActionSignature(
        ["ff".repeat(32), ...tags.slice(1)],
        batch.armActionAuth.signatureHex,
        batch.operatorAuthorityPkHex
      )
    ).toBe(false);
  });

  it("6. Enforces CSPRNG uniqueness across identical recipient inputs", () => {
    const addr = encodePayAddress();
    const b1 = createShieldedBatch({
      title: "Same",
      totalBudgetMicro: parseUsdtToMicro("1000"),
      recipients: [{ label: "Alice", role: "Dev", amountMicro: parseUsdtToMicro("1000"), payAddress: addr }],
    });
    const b2 = createShieldedBatch({
      title: "Same",
      totalBudgetMicro: parseUsdtToMicro("1000"),
      recipients: [{ label: "Alice", role: "Dev", amountMicro: parseUsdtToMicro("1000"), payAddress: addr }],
    });
    expect(b1.notes[0].pedersenCommitment).not.toBe(b2.notes[0].pedersenCommitment);
    expect(b1.notes[0].spendingSecret).not.toBe(b2.notes[0].spendingSecret);
    expect(b1.notes[0].armCommitment).not.toBe(b2.notes[0].armCommitment);
    expect(b1.merkleTree.root).not.toBe(b2.merkleTree.root);
    // Avoid unused import warning for modN
    expect(modN(1n)).toBe(1n);
  });

  it("7. Blocks tampered issuedAtIso on signed receipt and tampered proofHash on Range64 / Balance NIZK", () => {
    const batch = createShieldedBatch({
      title: "Hash Binding Test",
      totalBudgetMicro: parseUsdtToMicro("5000"),
      recipients: [
        { label: "Alice", role: "Dev", amountMicro: parseUsdtToMicro("5000"), payAddress: encodePayAddress() },
      ],
    });
    const receipt = issueSelectiveDisclosureReceipt(batch, batch.notes[0].noteId, "SINGLE_RECIPIENT");
    expect(verifySelectiveDisclosureReceipt(receipt, batch.merkleTree.root, batch.operatorAuthorityPkHex).verified).toBe(true);

    // Tamper issuedAtIso -> ARM signature check MUST fail!
    const badTime = structuredClone(receipt);
    badTime.issuedAtIso = "2099-01-01T00:00:00.000Z";
    const badTimeRes = verifySelectiveDisclosureReceipt(badTime, batch.merkleTree.root, batch.operatorAuthorityPkHex);
    expect(badTimeRes.verified).toBe(false);
    expect(badTimeRes.checks[1].passed).toBe(false);

    // Tamper Range64 proofHash -> verifyRange64 MUST fail!
    const badRp = structuredClone(batch.notes[0].rangeProof);
    badRp.proofHash = "00".repeat(32);
    expect(verifyRange64(batch.notes[0].pedersenCommitment, badRp, batch.notes[0].rangeProofContextHex).valid).toBe(false);

    // Tamper Balance NIZK proofHash -> verifyBalanceConservation MUST fail!
    const badBal = structuredClone(batch.balanceProof);
    badBal.proofHash = "ff".repeat(32);
    expect(
      verifyBalanceConservation(
        batch.notes.map((n) => n.pedersenCommitment),
        batch.totalBudgetMicro,
        batch.merkleTree.root,
        badBal
      ).valid
    ).toBe(false);
  });

  it("8. Uses exact 64-byte raw binary SHA-256 Merkle pair hash matching Solidity abi.encodePacked", () => {
    const left = "ab".repeat(32);
    const right = "cd".repeat(32);
    const expectedSolidityHash = createHash("sha256")
      .update(Buffer.concat([Buffer.from(left, "hex"), Buffer.from(right, "hex")]))
      .digest("hex");
    expect(hashPair(left, right)).toBe(expectedSolidityHash);
  });

  it("9. Performs lossless 6<->18 decimal BSC USDT scaling and rejects sub-micro dust", () => {
    const micro25k = parseUsdtToMicro("25000"); // 25_000_000_000n
    const wei25k = scaleMicroToTokenUnits(micro25k, BSC_USDT_DECIMALS);
    expect(wei25k).toBe(25_000n * 10n ** 18n);
    expect(wei25k > (1n << 64n) - 1n).toBe(true); // Exceeds uint64.max!
    expect(scaleTokenUnitsToMicro(wei25k, 18)).toBe(micro25k);

    // 6-decimal identity
    expect(scaleMicroToTokenUnits(micro25k, 6)).toBe(micro25k);
    expect(scaleTokenUnitsToMicro(micro25k, 6)).toBe(micro25k);

    // Fractional sub-micro dust (1 wei on 18-dec token) & negative inputs MUST throw
    expect(() => scaleTokenUnitsToMicro(wei25k + 1n, 18)).toThrow(/dust/i);
    expect(() => scaleMicroToTokenUnits(-1n, 18)).toThrow();
    expect(() => scaleTokenUnitsToMicro(-1n, 18)).toThrow();
    expect(() => scaleMicroToTokenUnits(1n, 5)).toThrow();
    expect(() => scaleMicroToTokenUnits(1n, 19)).toThrow();
  });

  it("10. Matches viem/Solidity sha256(abi.encodePacked(...)) byte-for-byte in buildOnchainDepositBundle", () => {
    const batch = createShieldedBatch({
      title: "Bridge Parity",
      totalBudgetMicro: parseUsdtToMicro("25000"),
      recipients: [
        { label: "Elena Park", role: "Lead", amountMicro: parseUsdtToMicro("8500"), payAddress: encodePayAddress() },
        { label: "Marcus Chen", role: "ZK", amountMicro: parseUsdtToMicro("7250"), payAddress: encodePayAddress() },
      ],
    });
    const auths = [
      "0x70997970C51812dc3A010C7d01b50e0d17dc79C8",
      "0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC",
      "0x90F79bf6EB2c4f870365E785982E1f101E93b906",
    ];
    const bundle = buildOnchainDepositBundle(batch, auths, 18);
    expect(bundle.tokenDecimals).toBe(18);
    expect(bundle.totalOnchainAmount).toBe(25_000n * 10n ** 18n);
    expect(bundle.leaves.length).toBe(3);

    batch.notes.forEach((n, i) => {
      const amt18 = n.amountMicro * 10n ** 12n;
      const nfHash = viemSha256(encodePacked(["bytes32"], [`0x${n.nullifier}`]));
      const expectedLeaf = viemSha256(
        encodePacked(
          ["bytes32", "address", "uint256", "bytes32"],
          [`0x${n.commitment}`, auths[i] as `0x${string}`, amt18, nfHash]
        )
      );
      expect(`0x${computeOnchainBoundLeaf(n.commitment, auths[i], amt18, n.nullifier)}`).toBe(expectedLeaf);
      expect(bundle.claimItems[i].boundLeaf).toBe(expectedLeaf);
      expect(bundle.claimItems[i].onchainAmount).toBe(amt18);
    });
  });
});
