/**
 * Compiles contracts/ShieldVaultPool.sol using official solc 0.8.24.
 * Asserts 0 errors and 0 warnings, emits src/generated/ShieldVaultPoolArtifact.json.
 */

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import solc from "solc";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const rootDir = path.resolve(__dirname, "..");
const contractPath = path.join(rootDir, "contracts", "ShieldVaultPool.sol");
const outDir = path.join(rootDir, "src", "generated");
const outPath = path.join(outDir, "ShieldVaultPoolArtifact.json");

const source = fs.readFileSync(contractPath, "utf8");

const input = {
  language: "Solidity",
  sources: {
    "ShieldVaultPool.sol": { content: source },
  },
  settings: {
    optimizer: { enabled: true, runs: 200 },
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

const compiled = output.contracts["ShieldVaultPool.sol"]["ShieldVaultPool"];
const bytecode = compiled.evm.bytecode.object;
const deployedBytecode = compiled.evm.deployedBytecode.object;

if (!bytecode || bytecode.length < 200 || !/^[0-9a-f]+$/i.test(bytecode)) {
  console.error("Invalid EVM bytecode generated:", bytecode?.slice(0, 24));
  process.exit(1);
}

const artifact = {
  contractName: "ShieldVaultPool",
  compilerVersion: solc.version(),
  optimizer: { enabled: true, runs: 200 },
  errorsCount: errors.length,
  warningsCount: warnings.length,
  bytecode: `0x${bytecode}`,
  bytecodeBytes: bytecode.length / 2,
  deployedBytecodeBytes: deployedBytecode.length / 2,
  methodIdentifiers: compiled.evm.methodIdentifiers,
  abi: compiled.abi,
};

fs.mkdirSync(outDir, { recursive: true });
fs.writeFileSync(outPath, JSON.stringify(artifact, null, 2), "utf8");
console.log(
  `SOLC_COMPILE=OK version=${artifact.compilerVersion} errors=0 warnings=0 bytecodeBytes=${artifact.bytecodeBytes} deployedBytes=${artifact.deployedBytecodeBytes}`
);
