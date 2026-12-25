/**
 * Live AnomaPay v2 Production Client (read-only live probes + dry quote requests, zero fake quotes).
 * Uses the real Heliax production services discovered from https://anomapay.app/enter:
 *   - Backend: https://pay.v2.prod.heliax.app
 *   - Galileo Indexer: https://galileo.v2.prod.heliax.app
 *
 * Confirmed live (Dec 25, 2026):
 *   - /health (200 OK, api_version: "v2", transactions_enabled: true)
 *   - /configuration/all (200 OK, 5 mainnet chains: ethereum, base, arbitrum, bsc, monad; testnetCount: 0)
 *   - /tokens/prices (200 OK, live BSC Mainnet USDT price)
 *   - POST /transactions/bsc/estimate-fee (200 OK with Base64 Permit2 + feeToken: usdt.address)
 *   - POST /transactions/bsc/estimate-duration (200 OK with Base64 Permit2)
 *   - galileo /health (200 OK, live chain_id: 56 indexing progress)
 */

import {
  TransferBuilder,
  createUserKeyring,
  type Parameters as SdkParameters,
} from "@anomaorg/anoma-app-sdk";
import type { Address } from "viem";
import { ensureAnomaWasmReady } from "./anomaAdapter";

export const ANOMAPAY_V2_BACKEND = "https://pay.v2.prod.heliax.app";
export const ANOMAPAY_V2_INDEXER = "https://galileo.v2.prod.heliax.app";

export interface LiveAnomaPayStatus {
  ok: boolean;
  checkedAtIso: string;
  backendVersion: string;
  transactionsEnabled: boolean;
  totalChains: number;
  testnetCount: number;
  bscChainId: number | null;
  bscProtocolAdapter: string;
  bscForwarder: string;
  bscUsdtAddress: string;
  bscUsdtPriceUsd: number | null;
  galileoIndexedBlockBsc: number | null;
  estimateFeeStatus: number | null;
  baseFee: string | null;
  percentageFee: string | null;
  feeTokenDecimals: number | null;
  estimateDurationStatus: number | null;
  estimatedTotalSeconds: number | null;
  quoteError?: string;
  realTransferBlocker: string;
  error?: string;
}

function bytesToBase64(bytes: Uint8Array): string {
  let binary = "";
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary);
}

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

export async function fetchLiveAnomaPayStatus(): Promise<LiveAnomaPayStatus> {
  const checkedAtIso = new Date().toISOString();
  const realTransferBlocker =
    "AnomaPay v2 production exposes 0 testnets (testnet: false across all 5 chains). Broadcasting 1 real POST /transactions/bsc transfer requires a funded BSC Mainnet (Chain 56) wallet with BNB gas, USDT/USDC, and a user Permit2 EIP-712 signature.";

  try {
    const [healthRes, cfgRes, galileoRes] = await Promise.all([
      fetch(`${ANOMAPAY_V2_BACKEND}/health`),
      fetch(`${ANOMAPAY_V2_BACKEND}/configuration/all`),
      fetch(`${ANOMAPAY_V2_INDEXER}/health`),
    ]);
    if (!healthRes.ok || !cfgRes.ok || !galileoRes.ok) {
      throw new Error(`HTTP ${healthRes.status}/${cfgRes.status}/${galileoRes.status}`);
    }

    const health = (await healthRes.json()) as { version?: string; transactions_enabled?: boolean };
    const cfg = (await cfgRes.json()) as {
      configurations?: Array<{
        chain?: string;
        chainId?: number;
        testnet?: boolean;
        protocolAdapterAddress?: string;
        forwarderAddress?: string;
        transferLogicVerifyingKey?: string;
        tokens?: Array<{ symbol: string; address: string; decimals?: number }>;
      }>;
    };
    const galileo = (await galileoRes.json()) as {
      indexing_progress?: Array<{ chain_id: number; latest_processed_block: number }>;
    };

    const configs = cfg.configurations ?? [];
    const testnetCount = configs.filter((c) => c.testnet === true).length;
    const bsc = configs.find((c) => Number(c.chainId) === 56);
    const usdt = bsc?.tokens?.find((t) => t.symbol === "USDT");

    let usdtPrice: number | null = null;
    if (usdt?.address) {
      const pRes = await fetch(`${ANOMAPAY_V2_BACKEND}/tokens/prices?tokens=bsc:${usdt.address}`);
      if (pRes.ok) {
        const pJson = (await pRes.json()) as { prices?: Array<{ usdPrice?: number }> };
        usdtPrice = pJson.prices?.[0]?.usdPrice ?? null;
      }
    }

    // Optional live dry quote probes (Base64 32B nonce + Base64 65B signature + token address feeToken)
    let estimateFeeStatus: number | null = null;
    let baseFee: string | null = null;
    let percentageFee: string | null = null;
    let feeTokenDecimals: number | null = null;
    let estimateDurationStatus: number | null = null;
    let estimatedTotalSeconds: number | null = null;
    let quoteError: string | undefined;

    if (bsc?.transferLogicVerifyingKey && bsc.forwarderAddress && usdt?.address) {
      try {
        await ensureAnomaWasmReady();
        const builder = await TransferBuilder.init(String(bsc.transferLogicVerifyingKey));
        const keyring = createUserKeyring();
        const demoEvmAddr: Address = "0x000000000000000000000000000000000000dEaD";
        const decimals = usdt.decimals ?? 18;
        const mintResources = builder.client.createMintResources({
          userAddress: demoEvmAddr,
          forwarderAddress: bsc.forwarderAddress as Address,
          token: usdt.address as Address,
          quantity: 10n * 10n ** BigInt(decimals),
          keyring,
        });
        const nonceBytes = new Uint8Array(32).fill(1);
        const sigBytes = new Uint8Array(65).fill(0x11);
        sigBytes[64] = 0x1b;
        const parameters = builder.buildMintParameters(
          mintResources,
          {
            deadline: Math.floor(Date.now() / 1000) + 1800,
            nonce: bytesToBase64(nonceBytes),
            signature: bytesToBase64(sigBytes),
          },
          demoEvmAddr,
          usdt.address as Address,
          keyring
        );
        const formattedParams = formatParametersV2(parameters);

        const [feeRes, durRes] = await Promise.all([
          fetch(`${ANOMAPAY_V2_BACKEND}/transactions/bsc/estimate-fee`, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ feeToken: usdt.address, transaction: formattedParams }, bigIntReplacer),
          }),
          fetch(`${ANOMAPAY_V2_BACKEND}/transactions/bsc/estimate-duration`, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify(formattedParams, bigIntReplacer),
          }),
        ]);
        estimateFeeStatus = feeRes.status;
        estimateDurationStatus = durRes.status;
        if (feeRes.ok) {
          const feeJson = (await feeRes.json()) as {
            baseFee?: string;
            percentageFee?: string;
            token?: { decimals?: number };
          };
          baseFee = feeJson.baseFee ?? null;
          percentageFee = feeJson.percentageFee ?? null;
          feeTokenDecimals = feeJson.token?.decimals ?? null;
        }
        if (durRes.ok) {
          const durJson = (await durRes.json()) as { estimatedTotalSeconds?: number };
          estimatedTotalSeconds = durJson.estimatedTotalSeconds ?? null;
        }
      } catch (qErr) {
        quoteError = qErr instanceof Error ? qErr.message : String(qErr);
      }
    }

    const bscProgress = galileo.indexing_progress?.find((p) => p.chain_id === 56);

    return {
      ok: true,
      checkedAtIso,
      backendVersion: health.version ?? "unknown",
      transactionsEnabled: Boolean(health.transactions_enabled),
      totalChains: configs.length,
      testnetCount,
      bscChainId: bsc?.chainId ?? null,
      bscProtocolAdapter: bsc?.protocolAdapterAddress ?? "",
      bscForwarder: bsc?.forwarderAddress ?? "",
      bscUsdtAddress: usdt?.address ?? "",
      bscUsdtPriceUsd: usdtPrice,
      galileoIndexedBlockBsc: bscProgress?.latest_processed_block ?? null,
      estimateFeeStatus,
      baseFee,
      percentageFee,
      feeTokenDecimals,
      estimateDurationStatus,
      estimatedTotalSeconds,
      quoteError,
      realTransferBlocker,
    };
  } catch (err) {
    return {
      ok: false,
      checkedAtIso,
      backendVersion: "",
      transactionsEnabled: false,
      totalChains: 0,
      testnetCount: 0,
      bscChainId: null,
      bscProtocolAdapter: "",
      bscForwarder: "",
      bscUsdtAddress: "",
      bscUsdtPriceUsd: null,
      galileoIndexedBlockBsc: null,
      estimateFeeStatus: null,
      baseFee: null,
      percentageFee: null,
      feeTokenDecimals: null,
      estimateDurationStatus: null,
      estimatedTotalSeconds: null,
      realTransferBlocker,
      error: err instanceof Error ? err.message : String(err),
    };
  }
}
