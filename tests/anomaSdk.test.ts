import fs from "node:fs";
import { fileURLToPath } from "node:url";
import { beforeAll, describe, expect, it } from "vitest";
import {
  AUTH_SIGNATURE_DOMAIN,
  PAY_ADDRESS_BYTE_LENGTH,
  deriveOfficialPayAddress,
  ensureAnomaWasmReady,
  inspectOfficialPayAddress,
  isOfficialPayAddressValid,
  signBatchWithArmWasm,
} from "../src/core/anomaAdapter";

// Node.js undici fetch() does not support file:// URLs; shim local .wasm reads for Vitest ONLY.
beforeAll(() => {
  const origFetch = globalThis.fetch;
  globalThis.fetch = async (input: RequestInfo | URL, init?: RequestInit) => {
    const urlStr = input instanceof URL ? input.toString() : typeof input === "string" ? input : input.url;
    if (urlStr.startsWith("file://") && urlStr.endsWith(".wasm")) {
      const buf = fs.readFileSync(fileURLToPath(urlStr));
      return new Response(buf, {
        status: 200,
        headers: { "Content-Type": "application/wasm" },
      });
    }
    return origFetch(input, init);
  };
});

describe("Official @anomaorg/anoma-app-sdk@2.0.1 & ARM Rust-WASM v2.0.0", () => {
  it("initializes real Rust-WASM ARM bindings cleanly", async () => {
    const status = await ensureAnomaWasmReady();
    if (!status.ready) console.error("WASM_INIT_ERROR:", status.error);
    expect(status.ready).toBe(true);
    expect(status.sdkVersion).toBe("2.0.1");
    expect(status.armBindingsVersion).toBe("2.0.0");
  });

  it("derives valid 135-byte Base58 + CRC32 Anoma Pay Addresses and rejects 1-char tampers", async () => {
    await ensureAnomaWasmReady();
    const { payAddress } = deriveOfficialPayAddress("Elena Park");
    expect(isOfficialPayAddressValid(payAddress)).toBe(true);

    const report = inspectOfficialPayAddress(payAddress);
    expect(report.valid).toBe(true);
    expect(report.totalBytes).toBe(PAY_ADDRESS_BYTE_LENGTH);
    expect(report.authorityPkHex.length).toBe(66); // 33 bytes
    expect(report.discoveryPkHex.length).toBe(66); // 33 bytes
    expect(report.encryptionPkHex.length).toBe(66); // 33 bytes
    expect(report.nullifierKeyCommitmentHex.length).toBe(64); // 32 bytes
    expect(report.crc32Hex.length).toBe(8); // 4 bytes

    // Corrupt last character -> CRC32 checksum MUST reject!
    const last = payAddress[payAddress.length - 1];
    const replacement = last === "A" ? "B" : "A";
    const tampered = payAddress.slice(0, -1) + replacement;
    expect(inspectOfficialPayAddress(tampered).valid).toBe(false);
  });

  it("executes real ARM Rust-WASM TokenTransferAuthorization signature and calculateLabelRef", async () => {
    await ensureAnomaWasmReady();
    const merkleRoot = "4399ce6809a25ce56067e4969e867507ab90b8598b4d89b0e1644b402f1a73b6";
    const auth = signBatchWithArmWasm(merkleRoot, "shieldvault-test-operator");

    expect(auth.domain).toBe(AUTH_SIGNATURE_DOMAIN);
    expect(auth.labelRefHex.length).toBe(64); // 32-byte digest
    expect(auth.signatureBytes).toBeGreaterThan(32);
    expect(auth.signatureHex.length).toBe(auth.signatureBytes * 2);
  });
});
