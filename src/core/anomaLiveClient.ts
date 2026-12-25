/**
 * Live AnomaPay v2 Production Client (read-only live probes, zero fake quotes).
 * Uses the real Heliax production services discovered from https://anomapay.app/enter:
 *   - Backend: https://pay.v2.prod.heliax.app
 *   - Galileo Indexer: https://galileo.v2.prod.heliax.app
 *
 * Confirmed live (Dec 25, 2026):
 *   - /health (200 OK, api_version: "v2", transactions_enabled: true)
 *   - /configuration/all (200 OK, 5 mainnet chains: ethereum, base, arbitrum, bsc, monad; testnetCount: 0)
 *   - /tokens/prices (200 OK, live BSC Mainnet USDT price)
 *   - galileo /health (200 OK, live chain_id: 56 indexing progress)
 */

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
  realTransferBlocker: string;
  error?: string;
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
        tokens?: Array<{ symbol: string; address: string }>;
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
      realTransferBlocker,
      error: err instanceof Error ? err.message : String(err),
    };
  }
}
