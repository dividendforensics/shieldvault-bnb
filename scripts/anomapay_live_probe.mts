/**
 * Live AnomaPay v2 Production Endpoint Probe (BSC Mainnet Chain 56).
 * Probes real Heliax production services discovered from https://anomapay.app/enter:
 *   - Backend: https://pay.v2.prod.heliax.app
 *   - Galileo Indexer: https://galileo.v2.prod.heliax.app
 *
 * Uses official @anomaorg/anoma-app-sdk@2.0.1 TransferBuilder + createMintResources
 * to build a real BSC Mainnet USDT mint Parameters payload and request live
 * estimate-fee / estimate-duration quotes without broadcasting a mainnet tx.
 * Saves verification/anomapay-live-probe-report.json.
 */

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

import {
  TransferBuilder,
  createUserKeyring,
  encodePayAddress,
  extractUserPublicKeys,
  initSdk,
  type Parameters as SdkParameters,
} from "@anomaorg/anoma-app-sdk";
import { toHex } from "@anomaorg/anoma-app-sdk/primitives";
import type { Address } from "viem";

const BACKEND_URL = "https://pay.v2.prod.heliax.app";
const INDEXER_URL = "https://galileo.v2.prod.heliax.app";

function toSnakeCase(key: string): string {
  return key.replace(/[A-Z]/g, (m) => `_${m.toLowerCase()}`).replace(/^_/, "");
}

function snakeKeys(obj: Record<string, unknown>): Record<string, unknown> {
  return Object.fromEntries(Object.entries(obj).map(([k, v]) => [toSnakeCase(k), v]));
}

function formatParametersV2(params: SdkParameters): Record<string, unknown> {
  const wrapResource = (entry: { resource: Record<string, unknown>; [k: string]: unknown }) => {
    const { resource, ...rest } = entry;
    return { ...rest, resource: snakeKeys(resource) };
  };
  return {
    resources: params.resources.map((item) =>
      "consumed" in item
        ? { consumed: wrapResource(item.consumed as unknown as { resource: Record<string, unknown> }) }
        : { created: wrapResource(item.created as unknown as { resource: Record<string, unknown> }) }
    ),
  };
}

function bigIntReplacer(_key: string, value: unknown): unknown {
  return typeof value === "bigint" ? value.toString() : value;
}

async function fetchJson(url: string, init?: RequestInit) {
  const res = await origFetch(url, {
    ...init,
    headers: {
      "User-Agent": "ShieldVault-BNB-Probe/4.3",
      ...(init?.headers ?? {}),
    },
  });
  const text = await res.text();
  let json: unknown = null;
  try {
    json = JSON.parse(text);
  } catch {
    json = text.slice(0, 400);
  }
  return { status: res.status, ok: res.ok, json };
}

async function main() {
  await initSdk();

  const health = await fetchJson(`${BACKEND_URL}/health`);
  const configRes = await fetchJson(`${BACKEND_URL}/configuration/all`);
  const configs = ((configRes.json as { configurations?: Array<Record<string, unknown>> })?.configurations ?? []);
  const testnetConfigs = configs.filter((c) => c.testnet === true);
  const bsc = configs.find((c) => Number(c.chainId) === 56) as Record<string, unknown> | undefined;
  if (!bsc) {
    throw new Error("BSC Mainnet (chainId 56) not found in live AnomaPay configuration!");
  }

  const tokens = (bsc.tokens as Array<{ symbol: string; address: Address; decimals: number }>) ?? [];
  const usdt = tokens.find((t) => t.symbol === "USDT");
  if (!usdt) throw new Error("USDT not found on BSC configuration!");

  const priceRes = await fetchJson(`${BACKEND_URL}/tokens/prices?tokens=bsc:${usdt.address}`);

  // Build real BSC Mainnet USDT mint Parameters payload via official TransferBuilder
  const keyring = createUserKeyring();
  const pubKeys = extractUserPublicKeys(keyring);
  const payAddress = encodePayAddress(pubKeys);
  const transferLogicVk = String(bsc.transferLogicVerifyingKey);
  const builder = await TransferBuilder.init(transferLogicVk);

  const demoEvmAddr: Address = "0x000000000000000000000000000000000000dEaD";
  const amountWei = 10n * 10n ** BigInt(usdt.decimals); // 10 USDT (18 decimals on BSC)
  const mintResources = builder.client.createMintResources({
    userAddress: demoEvmAddr,
    forwarderAddress: bsc.forwarderAddress as Address,
    token: usdt.address,
    quantity: amountWei,
    keyring,
  });

  // Dummy Permit2 signature strictly for dry estimate-fee / estimate-duration quoting (never broadcast!)
  // AnomaPay v2 backend requires Base64-encoded 32-byte nonce and Base64-encoded 65-byte signature.
  const dummyNonceB64 = Buffer.alloc(32, 1).toString("base64");
  const dummySigB64 = Buffer.concat([Buffer.alloc(64, 0x11), Buffer.from([0x1b])]).toString("base64");
  const dummyPermit2 = {
    deadline: Math.floor(Date.now() / 1000) + 1800,
    nonce: dummyNonceB64,
    signature: dummySigB64,
  };
  const parameters = builder.buildMintParameters(mintResources, dummyPermit2, demoEvmAddr, usdt.address, keyring);
  const formattedParams = formatParametersV2(parameters);

  // Live POST estimate-fee: feeToken MUST be the BSC token contract address (not symbol "USDT").
  const feeFieldUsed = "feeToken";
  const estimateFee = await fetchJson(`${BACKEND_URL}/transactions/bsc/estimate-fee`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ feeToken: usdt.address, transaction: formattedParams }, bigIntReplacer),
  });

  const estimateDuration = await fetchJson(`${BACKEND_URL}/transactions/bsc/estimate-duration`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(formattedParams, bigIntReplacer),
  });

  // Assert core live probes returned HTTP 200 OK (fail non-zero otherwise)
  const coreChecks: Array<[string, number]> = [
    ["health", health.status],
    ["configurations", configRes.status],
    ["usdtPrice", priceRes.status],
    ["estimateFee", estimateFee.status],
    ["estimateDuration", estimateDuration.status],
  ];
  for (const [name, status] of coreChecks) {
    if (status !== 200) {
      throw new Error(`AnomaPay v2 live probe ${name} returned HTTP ${status} (expected 200)!`);
    }
  }

  // Galileo v2 Indexer probes (ephemeral key — never real user key)
  const galileoHealth = await fetchJson(`${INDEXER_URL}/health`);
  const discPk = toHex(keyring.discoveryKeyPair.publicKey);
  const discSk = toHex(keyring.discoveryKeyPair.privateKey);
  const addKey = await fetchJson(`${INDEXER_URL}/add_key`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ public_key: discPk, secret_key: discSk }),
  });
  const syncStatus = await fetchJson(`${INDEXER_URL}/sync-status`, {
    headers: { "x-discovery-key": discSk },
  });
  const tags = await fetchJson(`${INDEXER_URL}/tags`, {
    headers: { "x-discovery-key": discSk },
  });
  const nullifying = await fetchJson(`${INDEXER_URL}/nullifying-transactions`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ nullifiers: [`0x${"00".repeat(32)}`] }),
  });

  const report = {
    probedAtIso: new Date().toISOString(),
    backendUrl: BACKEND_URL,
    indexerUrl: INDEXER_URL,
    backendHealth: { status: health.status, body: health.json },
    configurations: {
      status: configRes.status,
      totalChains: configs.length,
      chainIds: configs.map((c) => c.chainId),
      chains: configs.map((c) => c.chain),
      testnetCount: testnetConfigs.length,
    },
    bscMainnet: {
      chainId: bsc.chainId,
      enabled: bsc.enabled,
      testnet: bsc.testnet,
      protocolAdapterAddress: bsc.protocolAdapterAddress,
      forwarderAddress: bsc.forwarderAddress,
      genericCallForwarderAddress: bsc.genericCallForwarderAddress,
      transferLogicVerifyingKey: transferLogicVk,
      usdtAddress: usdt.address,
      usdtDecimals: usdt.decimals,
      tokenCount: tokens.length,
    },
    usdtPrice: { status: priceRes.status, body: priceRes.json },
    ephemeralPayAddressPrefix: `${payAddress.slice(0, 12)}...(${payAddress.length} chars)`,
    estimateFee: { status: estimateFee.status, feeFieldUsed, body: estimateFee.json },
    estimateDuration: { status: estimateDuration.status, body: estimateDuration.json },
    galileo: {
      healthStatus: galileoHealth.status,
      healthBody: galileoHealth.json,
      addKeyStatus: addKey.status,
      addKeyBody: addKey.json,
      syncStatus: syncStatus.status,
      syncBody: syncStatus.json,
      tagsStatus: tags.status,
      tagsBody: tags.json,
      nullifyingStatus: nullifying.status,
      nullifyingBody: nullifying.json,
    },
    realTransferBlocker:
      "pay.v2.prod.heliax.app exposes 0 testnets (testnet: false across all 5 chains: ethereum, base, arbitrum, bsc, monad). BSC Testnet (chainId 97) has 0 bytecode at ProtocolAdapter/ERC20Forwarder/GenericCallForwarder. Broadcasting 1 real POST /transactions/bsc transfer requires a funded BSC Mainnet (chainId 56) wallet with real BNB gas + USDT/USDC + user Permit2 EIP-712 signature.",
  };

  const __dirname = path.dirname(fileURLToPath(import.meta.url));
  const outPath = path.resolve(__dirname, "..", "verification", "anomapay-live-probe-report.json");
  fs.writeFileSync(outPath, JSON.stringify(report, null, 2), "utf8");
  console.log("BACKEND_HEALTH=", health.status, JSON.stringify(health.json));
  console.log("CHAINS=", report.configurations.chains.join(","), "TESTNET_COUNT=", testnetConfigs.length);
  console.log("USDT_PRICE=", priceRes.status, JSON.stringify(priceRes.json));
  console.log("ESTIMATE_FEE=", estimateFee.status, JSON.stringify(estimateFee.json));
  console.log("ESTIMATE_DURATION=", estimateDuration.status, JSON.stringify(estimateDuration.json));
  console.log("GALILEO_HEALTH=", galileoHealth.status);
  console.log("GALILEO_ADD_KEY=", addKey.status, JSON.stringify(addKey.json));
  console.log("GALILEO_SYNC=", syncStatus.status, JSON.stringify(syncStatus.json));
  console.log("GALILEO_TAGS=", tags.status, JSON.stringify(tags.json));
  console.log("GALILEO_NULLIFYING=", nullifying.status, JSON.stringify(nullifying.json));
  console.log("PROBE_SAVED=", outPath);
}

main().catch((err) => {
  console.error("ANOMAPAY_PROBE_FAIL:", err);
  process.exit(1);
});
