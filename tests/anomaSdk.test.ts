import fs from "node:fs";
import { fileURLToPath } from "node:url";
import { beforeAll, describe, expect, it } from "vitest";
import {
  AUTH_SIGNATURE_DOMAIN,
  PAY_ADDRESS_BYTE_LENGTH,
  authorizeAndVerifyArmAction,
  createArmShieldedNote,
  createRandomUserKeyring,
  decryptArmNoteCiphertext,
  ensureAnomaWasmReady,
  generateOfficialPayAddress,
  inspectOfficialPayAddress,
  isOfficialPayAddressValid,
  verifyArmActionSignature,
  verifyEncodedArmResource,
} from "../src/core/anomaAdapter";

// Node.js undici fetch() does not support file:// URLs; shim local .wasm reads for Vitest ONLY.
beforeAll(() => {
  const origFetch = globalThis.fetch;
  globalThis.fetch = async (input: RequestInfo | URL, init?: RequestInit) => {
    const urlStr = input instanceof URL ? input.toString() : typeof input === "string" ? input : input.url;
    if (urlStr.startsWith("file://") && urlStr.endsWith(".wasm")) {
      const buf = fs.readFileSync(fileURLToPath(urlStr));
      return new Response(buf, { status: 200, headers: { "Content-Type": "application/wasm" } });
    }
    return origFetch(input, init);
  };
});

describe("Official @anomaorg/anoma-app-sdk@2.0.1 & ARM Rust-WASM v2.0.0 Full Lifecycle (v4.0)", () => {
  it("initializes real Rust-WASM ARM bindings cleanly", async () => {
    const status = await ensureAnomaWasmReady();
    expect(status.ready).toBe(true);
    expect(status.sdkVersion).toBe("2.0.1");
    expect(status.armBindingsVersion).toBe("2.0.0");
  });

  it("generates CSPRNG-unique 135-byte raw (Base58+CRC32) Pay Addresses & rejects 1-char tampers", async () => {
    await ensureAnomaWasmReady();
    const a = generateOfficialPayAddress();
    const b = generateOfficialPayAddress();
    expect(a.payAddress).not.toBe(b.payAddress);
    expect(isOfficialPayAddressValid(a.payAddress)).toBe(true);

    const report = inspectOfficialPayAddress(a.payAddress);
    expect(report.valid).toBe(true);
    expect(report.totalBytes).toBe(PAY_ADDRESS_BYTE_LENGTH);
    expect(report.authorityPkHex.length).toBe(66);
    expect(report.discoveryPkHex.length).toBe(66);
    expect(report.encryptionPkHex.length).toBe(66);
    expect(report.nullifierKeyCommitmentHex.length).toBe(64);
    expect(report.crc32Hex.length).toBe(8);

    const last = a.payAddress[a.payAddress.length - 1];
    const tampered = a.payAddress.slice(0, -1) + (last === "A" ? "B" : "A");
    expect(inspectOfficialPayAddress(tampered).valid).toBe(false);
  });

  it("executes real ARM Resource.create, Ciphertext.encrypt/decrypt, ActionTree, and AuthorityVerifyingKey.verify()", async () => {
    await ensureAnomaWasmReady();
    const sender = createRandomUserKeyring();
    const receiver = createRandomUserKeyring();
    const wrongReceiver = createRandomUserKeyring();

    const note = createArmShieldedNote({
      quantityMicro: 8_500_000_000n,
      recipientKeyring: receiver,
      senderKeyring: sender,
      memoPayload: { noteId: "note-1", label: "Elena Park" },
      outputIndex: 0,
    });

    expect(note.armCommitmentHex.length).toBe(64);
    expect(note.armNullifierHex.length).toBe(64);
    expect(note.derivedNonceHex.length).toBe(64);
    expect(verifyEncodedArmResource(note.encodedResource, note.armCommitmentHex, 8_500_000_000n)).toBe(true);
    expect(verifyEncodedArmResource(note.encodedResource, note.armCommitmentHex, 1n)).toBe(false);

    // Real Ciphertext decryption succeeds with recipient key & FAILS with wrong key!
    const decrypted = decryptArmNoteCiphertext(note.ciphertextHex, note.recipientEncryptionSkHex);
    expect(decrypted.label).toBe("Elena Park");
    expect(decrypted.quantityMicro).toBe("8500000000");

    const wrongSkHex = Buffer.from(wrongReceiver.encryptionKeyPair.privateKey).toString("hex");
    expect(() => decryptArmNoteCiphertext(note.ciphertextHex, wrongSkHex)).toThrow();

    // Real ActionTree + authorize + AuthorityVerifyingKey.verify()
    const auth = authorizeAndVerifyArmAction([note.armNullifierHex], [note.armCommitmentHex], sender);
    expect(auth.domain).toBe(AUTH_SIGNATURE_DOMAIN);
    expect(auth.verifiedByWasm).toBe(true);
    expect(auth.permit2WitnessHex.length).toBeGreaterThan(32);

    expect(
      verifyArmActionSignature([note.armNullifierHex, note.armCommitmentHex], auth.signatureHex, auth.signerAuthorityPkHex)
    ).toBe(true);
    // Tampering tag leaf MUST fail verification!
    expect(
      verifyArmActionSignature([note.armCommitmentHex, note.armNullifierHex], auth.signatureHex, auth.signerAuthorityPkHex)
    ).toBe(false);
  });
});
