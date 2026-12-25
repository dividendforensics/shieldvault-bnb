/**
 * Compiles contracts/MockBEP20USDT.sol & contracts/ShieldVaultPool.sol using official solc 0.8.24.
 * Asserts 0 errors and 0 warnings; emits src/generated/ShieldVaultPoolArtifact.json.
 */

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import solc from "solc";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const rootDir = path.resolve(__dirname, "..");
const outDir = path.join(rootDir, "src", "generated");
const outPath = path.join(outDir, "ShieldVaultPoolArtifact.json");

const poolSource = fs.readFileSync(path.join(rootDir, "contracts", "ShieldVaultPool.sol"), "utf8");
const tokenSource = fs.readFileSync(path.join(rootDir, "contracts", "MockBEP20USDT.sol"), "utf8");

const input = {
  language: "Solidity",
  sources: {
    "ShieldVaultPool.sol": { content: poolSource },
    "MockBEP20USDT.sol": { content: tokenSource },
  },
  settings: {
    optimizer: { enabled: true, runs: 200 },
    viaIR: true,
    evmVersion: "paris",
    outputSelection: {
      "*": {
        "*": ["abi", "evm.bytecode.object", "evm.deployedBytecode.object", "evm.methodIdentifiers"],
      },
    },
  },
};

const output = JSON.parse(solc.compile(JSON.stringify(input)));
const diagnostics = output.errors || [];
const errors = diagnostics.filter((d) => d.severity === "error");
const warnings = diagnostics.filter((d) => d.severity === "warning");

if (errors.length > 0 || warnings.length > 0) {
  for (const d of diagnostics) {
    console.error(`[solc ${d.severity}] ${d.formattedMessage}`);
  }
  process.exit(1);
}

const pool = output.contracts["ShieldVaultPool.sol"]["ShieldVaultPool"];
const tok = output.contracts["MockBEP20USDT.sol"]["MockBEP20USDT"];
const tok18 = output.contracts["MockBEP20USDT.sol"]["MockBEP20USDT18"];

if (!pool.evm.bytecode.object || pool.evm.bytecode.object.length < 200) {
  console.error("Invalid ShieldVaultPool bytecode.");
  process.exit(1);
}

const artifact = {
  contractName: "ShieldVaultPool",
  version: "4.3.0",
  compilerVersion: solc.version(),
  optimizer: { enabled: true, runs: 200, viaIR: true, evmVersion: "paris" },
  errorsCount: 0,
  warningsCount: 0,
  bytecode: `0x${pool.evm.bytecode.object}`,
  bytecodeBytes: pool.evm.bytecode.object.length / 2,
  deployedBytecodeBytes: pool.evm.deployedBytecode.object.length / 2,
  methodIdentifiers: pool.evm.methodIdentifiers,
  abi: pool.abi,
  mockToken: {
    contractName: "MockBEP20USDT",
    bytecode: `0x${tok.evm.bytecode.object}`,
    bytecodeBytes: tok.evm.bytecode.object.length / 2,
    abi: tok.abi,
  },
  mockToken18: {
    contractName: "MockBEP20USDT18",
    decimals: 18,
    bytecode: `0x${tok18.evm.bytecode.object}`,
    bytecodeBytes: tok18.evm.bytecode.object.length / 2,
    abi: tok18.abi,
  },
};

fs.mkdirSync(outDir, { recursive: true });
fs.writeFileSync(outPath, JSON.stringify(artifact, null, 2), "utf8");
console.log(
  `SOLC_COMPILE=OK version=${artifact.compilerVersion} errors=0 warnings=0 poolBytes=${artifact.bytecodeBytes} poolDeployed=${artifact.deployedBytecodeBytes} tokenBytes=${artifact.mockToken.bytecodeBytes} token18Bytes=${artifact.mockToken18.bytecodeBytes}`
);
