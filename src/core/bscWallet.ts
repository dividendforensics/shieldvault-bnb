export interface WalletState {
  connected: boolean;
  mode: "LIVE_BSC_TESTNET" | "SANDBOX_MODE";
  address: string | null;
  chainId: string | null;
  networkLabel: string;
  message: string;
}

interface Eip1193Provider {
  request: (args: { method: string; params?: unknown[] }) => Promise<unknown>;
}

const BSC_TESTNET_CHAIN_ID_HEX = "0x61"; // 97
const BSC_TESTNET_PARAMS = {
  chainId: BSC_TESTNET_CHAIN_ID_HEX,
  chainName: "BNB Smart Chain Testnet",
  nativeCurrency: {
    name: "tBNB",
    symbol: "tBNB",
    decimals: 18,
  },
  rpcUrls: ["https://data-seed-prebsc-1-s1.binance.org:8545/"],
  blockExplorerUrls: ["https://testnet.bscscan.com"],
};

export function getInitialWalletState(): WalletState {
  return {
    connected: false,
    mode: "SANDBOX_MODE",
    address: null,
    chainId: null,
    networkLabel: "BSC Testnet Sandbox (Client-Side Crypto)",
    message:
      "No MetaMask required: real SHA-256 Merkle proofs, nullifiers, and viewing keys run 100% locally in your browser.",
  };
}

export async function connectBscTestnetWallet(): Promise<WalletState> {
  const eth = (window as unknown as { ethereum?: Eip1193Provider }).ethereum;
  if (!eth) {
    return {
      connected: false,
      mode: "SANDBOX_MODE",
      address: null,
      chainId: BSC_TESTNET_CHAIN_ID_HEX,
      networkLabel: "BSC Testnet Sandbox (No Wallet Detected)",
      message:
        "No EIP-1193 wallet detected in this browser. Staying in real client-side cryptographic sandbox mode with zero errors.",
    };
  }

  try {
    const accounts = (await eth.request({
      method: "eth_requestAccounts",
    })) as string[];
    const account = accounts?.[0] ?? null;

    try {
      await eth.request({
        method: "wallet_switchEthereumChain",
        params: [{ chainId: BSC_TESTNET_CHAIN_ID_HEX }],
      });
    } catch {
      await eth.request({
        method: "wallet_addEthereumChain",
        params: [BSC_TESTNET_PARAMS],
      });
    }

    const chainId = (await eth.request({ method: "eth_chainId" })) as string;
    return {
      connected: Boolean(account),
      mode: "LIVE_BSC_TESTNET",
      address: account,
      chainId,
      networkLabel: "BNB Smart Chain Testnet (Chain 97)",
      message: account
        ? `Connected to BSC Testnet via ${account.slice(0, 6)}...${account.slice(-4)}.`
        : "Wallet connected without an active account.",
    };
  } catch (err) {
    const detail = err instanceof Error ? err.message : "Connection canceled";
    return {
      connected: false,
      mode: "SANDBOX_MODE",
      address: null,
      chainId: null,
      networkLabel: "BSC Testnet Sandbox (Fallback)",
      message: `Wallet connection skipped (${detail}). Running real client-side cryptographic engine.`,
    };
  }
}
