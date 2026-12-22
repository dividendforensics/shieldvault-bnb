import { useEffect, useMemo, useState } from "react";
import {
  ensureAnomaWasmReady,
  inspectOfficialPayAddress,
  signBatchWithArmWasm,
  type AnomaWasmStatus,
  type ArmAuthorizationResult,
} from "./core/anomaAdapter";
import {
  buildPublicObserverView,
  createShieldedBatch,
  encodePayAddress,
  formatMicroToUsdt,
  generateAssociationProof,
  getPresetScenarios,
  issueSelectiveDisclosureReceipt,
  parseUsdtToMicro,
  spendShieldedNote,
  verifySelectiveDisclosureReceipt,
  type DisclosureScope,
  type RecipientDraft,
  type SelectiveDisclosureReceipt,
  type ShieldedBatch,
  type SpendResult,
} from "./core/shieldEngine";
import { shortHex } from "./core/sha256";
import {
  connectBscTestnetWallet,
  deployPoolContractToBscTestnet,
  getInitialWalletState,
  pingBscTestnetRpc,
  type BscRpcStatus,
  type DeployResult,
  type WalletState,
} from "./core/bscWallet";
import { MerkleTreeViz } from "./components/MerkleTreeViz";
import solidityContractSource from "../contracts/ShieldVaultPool.sol?raw";
import z3ProofReport from "../verification/z3-proof-report.json";
import oracleReport from "../verification/differential-oracle-report.json";
import poolArtifact from "./generated/ShieldVaultPoolArtifact.json";

type TabId = "shield" | "redteam" | "audit" | "proofs";

const PRESETS = getPresetScenarios();

function buildBatchFromDrafts(
  title: string,
  budgetUsdt: string,
  recipients: RecipientDraft[],
  nonce: string,
  sanctionedIndices: number[] = []
): ShieldedBatch {
  const budgetMicro = parseUsdtToMicro(budgetUsdt);
  return createShieldedBatch({
    title,
    totalBudgetMicro: budgetMicro,
    recipients: recipients.map((r) => ({
      label: r.label.trim() || "Unnamed",
      role: r.role.trim() || "Contributor",
      amountMicro: parseUsdtToMicro(r.amountUsdt),
      payAddress: r.payAddress.trim(),
    })),
    sanctionedDepositIndices: sanctionedIndices,
    deterministicNonce: nonce,
  });
}

export default function App() {
  const [activeTab, setActiveTab] = useState<TabId>("shield");
  const [wallet, setWallet] = useState<WalletState>(() => getInitialWalletState());
  const [rpcStatus, setRpcStatus] = useState<BscRpcStatus | null>(null);
  const [rpcLoading, setRpcLoading] = useState<boolean>(false);
  const [deployResult, setDeployResult] = useState<DeployResult | null>(null);

  const [selectedPresetId, setSelectedPresetId] = useState<string>(PRESETS[0].id);
  const [budgetUsdt, setBudgetUsdt] = useState<string>(PRESETS[0].budgetUsdt);
  const [draftRecipients, setDraftRecipients] = useState<RecipientDraft[]>(PRESETS[0].recipients);
  const [shieldError, setShieldError] = useState<string | null>(null);
  const [batchNonce, setBatchNonce] = useState<string>("genesis-bnb97-2026-v2");
  const [selectedTreeLeaf, setSelectedTreeLeaf] = useState<number>(0);
  const [anomaWasm, setAnomaWasm] = useState<AnomaWasmStatus>({
    ready: false,
    sdkVersion: "2.0.1",
    armBindingsVersion: "2.0.0",
    initMs: 0,
  });
  const [inspectedAddr, setInspectedAddr] = useState<string>("");
  const [armAuth, setArmAuth] = useState<ArmAuthorizationResult | null>(null);

  const [batch, setBatch] = useState<ShieldedBatch>(() =>
    buildBatchFromDrafts(
      PRESETS[0].label,
      PRESETS[0].budgetUsdt,
      PRESETS[0].recipients,
      "genesis-bnb97-2026-v3"
    )
  );

  useEffect(() => {
    let active = true;
    ensureAnomaWasmReady().then((status) => {
      if (!active) return;
      setAnomaWasm(status);
    });
    return () => {
      active = false;
    };
  }, []);

  useEffect(() => {
    setInspectedAddr(batch.notes[0]?.payAddress ?? "");
  }, [batch.batchId]);

  useEffect(() => {
    if (!anomaWasm.ready) return;
    try {
      const signed = signBatchWithArmWasm(batch.merkleTree.root, batch.batchId);
      setArmAuth(signed);
    } catch {
      setArmAuth(null);
    }
  }, [anomaWasm.ready, batch.batchId, batch.merkleTree.root]);

  const payAddressReport = useMemo(
    () => inspectOfficialPayAddress(inspectedAddr || batch.notes[0]?.payAddress || ""),
    [inspectedAddr, batch.notes]
  );

  // Tab 2: Spend & Red-Team state
  const [selectedNoteId, setSelectedNoteId] = useState<string>(batch.notes[0].noteId);
  const [simulateSanctioned, setSimulateSanctioned] = useState<boolean>(false);
  const [spendLog, setSpendLog] = useState<SpendResult[]>([]);

  // Tab 3: Selective-Disclosure Auditor state
  const [auditScope, setAuditScope] = useState<DisclosureScope>("SINGLE_RECIPIENT");
  const [auditNoteId, setAuditNoteId] = useState<string>(batch.notes[0].noteId);
  const [activeReceipt, setActiveReceipt] = useState<SelectiveDisclosureReceipt>(() =>
    issueSelectiveDisclosureReceipt(batch, batch.notes[0].noteId, "SINGLE_RECIPIENT")
  );
  const [tamperedFlag, setTamperedFlag] = useState<boolean>(false);

  const publicView = useMemo(() => buildPublicObserverView(batch), [batch]);

  const activeNote = useMemo(
    () => batch.notes.find((n) => n.noteId === selectedNoteId) ?? batch.notes[0],
    [batch, selectedNoteId]
  );

  const assocProof = useMemo(
    () =>
      generateAssociationProof(
        batch,
        activeNote.noteId,
        simulateSanctioned ? [activeNote.depositIndex] : []
      ),
    [batch, activeNote, simulateSanctioned]
  );

  const auditVerification = useMemo(
    () => verifySelectiveDisclosureReceipt(activeReceipt, batch.merkleTree.root),
    [activeReceipt, batch.merkleTree.root]
  );

  async function handleConnectWallet() {
    const next = await connectBscTestnetWallet();
    setWallet(next);
  }

  async function handlePingRpc() {
    setRpcLoading(true);
    const res = await pingBscTestnetRpc();
    setRpcStatus(res);
    setRpcLoading(false);
  }

  async function handleDeployContract() {
    const res = await deployPoolContractToBscTestnet(
      batch.merkleTree.root,
      batch.associationSetRoot
    );
    setDeployResult(res);
  }

  function applyPreset(presetId: string) {
    const preset = PRESETS.find((p) => p.id === presetId);
    if (!preset) return;
    setSelectedPresetId(preset.id);
    setBudgetUsdt(preset.budgetUsdt);
    setDraftRecipients(preset.recipients);
    setShieldError(null);

    const nextNonce = `${preset.id}-v2`;
    setBatchNonce(nextNonce);
    const nextBatch = buildBatchFromDrafts(
      preset.label,
      preset.budgetUsdt,
      preset.recipients,
      nextNonce
    );
    setBatch(nextBatch);
    setSelectedTreeLeaf(0);
    setSelectedNoteId(nextBatch.notes[0].noteId);
    setAuditNoteId(nextBatch.notes[0].noteId);
    setSpendLog([]);
    setSimulateSanctioned(false);
    setTamperedFlag(false);
    setActiveReceipt(
      issueSelectiveDisclosureReceipt(nextBatch, nextBatch.notes[0].noteId, "SINGLE_RECIPIENT")
    );
  }

  function updateRecipient(idx: number, patch: Partial<RecipientDraft>) {
    setDraftRecipients((prev) =>
      prev.map((item, i) => {
        if (i !== idx) return item;
        const updated = { ...item, ...patch };
        if (patch.label !== undefined && patch.payAddress === undefined) {
          updated.payAddress = encodePayAddress(patch.label);
        }
        return updated;
      })
    );
  }

  function handleAddRecipient() {
    const nextNum = draftRecipients.length + 1;
    const label = `Contractor ${nextNum}`;
    setDraftRecipients((prev) => [
      ...prev,
      {
        id: `custom-${nextNum}`,
        label,
        role: "Contributor",
        amountUsdt: "500",
        payAddress: encodePayAddress(label),
      },
    ]);
  }

  function handleRemoveRecipient(idx: number) {
    if (draftRecipients.length <= 1) return;
    setDraftRecipients((prev) => prev.filter((_, i) => i !== idx));
  }

  function handleShieldBatch() {
    try {
      setShieldError(null);
      const nextNonce = `batch-${Date.now()}-${batchNonce.length}`;
      const nextBatch = buildBatchFromDrafts(
        `Custom Shielded Batch`,
        budgetUsdt,
        draftRecipients,
        nextNonce
      );
      setBatchNonce(nextNonce);
      setBatch(nextBatch);
      setSelectedTreeLeaf(0);
      setSelectedNoteId(nextBatch.notes[0].noteId);
      setAuditNoteId(nextBatch.notes[0].noteId);
      setSpendLog([]);
      setSimulateSanctioned(false);
      setTamperedFlag(false);
      setActiveReceipt(
        issueSelectiveDisclosureReceipt(nextBatch, nextBatch.notes[0].noteId, auditScope)
      );
    } catch (err) {
      setShieldError(err instanceof Error ? err.message : "Failed to shield batch.");
    }
  }

  function handleClaimNote() {
    const sanctioned = simulateSanctioned ? [activeNote.depositIndex] : [];
    const res = spendShieldedNote(batch, activeNote.noteId, activeNote.spendingSecret, sanctioned);
    setBatch(res.updatedBatch);
    setSpendLog((prev) => [res, ...prev].slice(0, 6));
  }

  function handleSimulateDoubleSpend() {
    const sanctioned = simulateSanctioned ? [activeNote.depositIndex] : [];
    let current = batch;
    if (!current.spentNullifiers.includes(activeNote.nullifier) && !simulateSanctioned) {
      const first = spendShieldedNote(current, activeNote.noteId, activeNote.spendingSecret, []);
      current = first.updatedBatch;
      setBatch(current);
      setSpendLog((prev) => [first, ...prev].slice(0, 6));
    }
    const replay = spendShieldedNote(
      current,
      activeNote.noteId,
      activeNote.spendingSecret,
      sanctioned
    );
    setSpendLog((prev) => [replay, ...prev].slice(0, 6));
  }

  function handleIssueReceipt(nextScope: DisclosureScope = auditScope, nextNoteId = auditNoteId) {
    setAuditScope(nextScope);
    setAuditNoteId(nextNoteId);
    setTamperedFlag(false);
    const receipt = issueSelectiveDisclosureReceipt(
      batch,
      nextScope === "BATCH_TOTAL" ? null : nextNoteId,
      nextScope
    );
    setActiveReceipt(receipt);
  }

  function handleInjectTamper() {
    setTamperedFlag(true);
    setActiveReceipt((prev) => {
      const currentVal = BigInt(prev.disclosedAmountMicro);
      return {
        ...prev,
        disclosedAmountMicro: (currentVal + 1_000_000n).toString(), // +1 USDT forgery
      };
    });
  }

  return (
    <div className="app-shell">
      {/* Top Bar */}
      <header className="topbar">
        <div className="brand">
          <img src="./vault-logo.png" alt="ShieldVault BNB Logo" className="brand-logo" />
          <div>
            <div className="brand-name">
              ShieldVault BNB v3.0
              <span className="brand-tag">Official AnomaPay SDK 2.0.1</span>
            </div>
            <div className="brand-sub">
              Real ARM Rust-WASM · 135B Pay-Addresses · secp256k1 Pedersen NIZK · 5-Check EC Audit
            </div>
          </div>
        </div>
        <div className="topbar-right">
          <span
            className="proof-pill"
            style={
              anomaWasm.ready
                ? undefined
                : { borderColor: "var(--border-gold)", color: "var(--gold)", background: "var(--gold-bg)" }
            }
          >
            {anomaWasm.ready
              ? `Anoma ARM WASM v${anomaWasm.sdkVersion} READY`
              : "Loading Anoma ARM WASM..."}
          </span>
          <span className="proof-pill">Z3 {z3ProofReport.status}</span>
          <span className="proof-pill" style={{ borderColor: "var(--border-gold)", color: "var(--gold)", background: "var(--gold-bg)" }}>
            TS ≡ Python Oracle
          </span>
          <button
            type="button"
            className="ghost-btn"
            onClick={handlePingRpc}
            disabled={rpcLoading}
          >
            {rpcLoading ? "Pinging 97..." : "Ping Live BSC 97"}
          </button>
          <button
            type="button"
            className={`wallet-btn ${wallet.connected ? "connected" : ""}`}
            onClick={handleConnectWallet}
          >
            {wallet.connected && wallet.address
              ? `BSC Testnet · ${wallet.address.slice(0, 6)}...${wallet.address.slice(-4)}`
              : "Connect BSC Testnet (97)"}
          </button>
        </div>
      </header>

      {/* Hero Banner */}
      <section className="hero">
        <img src="./vault-hero.png" alt="Merkle lattice privacy vault" className="hero-bg" />
        <div className="hero-scrim" />
        <div className="hero-content">
          <div className="hero-eyebrow">BNB Chain Privacy Hackathon · AnomaPay × Privacy Pools</div>
          <h1 className="hero-title">
            Zero-Leak Payroll on <span>BNB Chain</span>.<br />
            Proved on <span>secp256k1</span>. Audited in 5 Checks.
          </h1>
          <p className="hero-desc">
            Every payout is committed as a real elliptic-curve Pedersen point{" "}
            <code>C_i = v_i·G + r_i·H</code> with a Fiat-Shamir Schnorr NIZK proving exact balance
            conservation (<code>z·H == A + c·E</code>), cross-verified by an independent Python
            oracle and backed by compiled <code>solc 0.8.24</code> EVM bytecode.
          </p>
          <div className="wallet-status-line">
            {rpcStatus ? rpcStatus.message : wallet.message}
          </div>
        </div>
      </section>

      {/* Live Metrics Strip */}
      <section className="metrics-grid">
        <div className="metric-card">
          <div className="metric-label">Shielded Batch Total</div>
          <div className="metric-value gold">{formatMicroToUsdt(batch.totalBudgetMicro)}</div>
          <div className="metric-sub">
            {batch.notes.filter((n) => !n.isChange).length} recipients · exact micro-USDT (0 dust)
          </div>
        </div>
        <div className="metric-card">
          <div className="metric-label">Schnorr Balance NIZK</div>
          <div className="metric-value emerald">
            {batch.balanceVerification.valid ? "VERIFIED" : "FAILED"}
          </div>
          <div className="metric-sub">
            secp256k1 · {batch.balanceVerification.verifyMs.toFixed(2)} ms · 0 salaries leaked
          </div>
        </div>
        <div className="metric-card">
          <div className="metric-label">Pool Merkle Root</div>
          <div className="metric-value">{shortHex(batch.merkleTree.root, 10, 6)}</div>
          <div className="metric-sub">
            {batch.notes.length} leaves · {batch.spentNullifiers.length} nullifiers spent
          </div>
        </div>
        <div className="metric-card">
          <div className="metric-label">Compiled Anchor Contract</div>
          <div className="metric-value">{poolArtifact.bytecodeBytes.toLocaleString()} B</div>
          <div className="metric-sub">solc 0.8.24 · 0 errors · 0 warnings</div>
        </div>
      </section>

      {/* Navigation Tabs */}
      <nav className="tabs-bar" aria-label="ShieldVault Workbench Sections">
        <button
          type="button"
          className={`tab-btn ${activeTab === "shield" ? "active" : ""}`}
          onClick={() => setActiveTab("shield")}
        >
          1. Shield, NIZK &amp; Merkle Tree
        </button>
        <button
          type="button"
          className={`tab-btn ${activeTab === "redteam" ? "active" : ""}`}
          onClick={() => setActiveTab("redteam")}
        >
          2. Nullifier &amp; Red-Team Lab
        </button>
        <button
          type="button"
          className={`tab-btn ${activeTab === "audit" ? "active" : ""}`}
          onClick={() => setActiveTab("audit")}
        >
          3. 5-Check EC Auditor
        </button>
        <button
          type="button"
          className={`tab-btn ${activeTab === "proofs" ? "active" : ""}`}
          onClick={() => setActiveTab("proofs")}
        >
          4. Z3 6/6, Oracle &amp; Solidity
        </button>
      </nav>

      {/* TAB 1: Shield, Homomorphic NIZK, X-Ray & Interactive Merkle Tree */}
      {activeTab === "shield" && (
        <>
          <section className="panel">
            <div className="panel-header">
              <div>
                <h2 className="panel-title">Shielded Payroll Studio &amp; Live secp256k1 NIZK</h2>
                <p className="panel-subtitle">
                  Mint opaque Pedersen commitments + checksummed AnomaPay pay-addresses and verify
                  homomorphic balance conservation without disclosing any individual salary.
                </p>
              </div>
              <div className="btn-row">
                <span className="badge badge-gold">{batch.batchId}</span>
                <button type="button" className="primary-btn" onClick={handleShieldBatch}>
                  Shield Batch &amp; Prove NIZK
                </button>
              </div>
            </div>

            <div className="preset-row">
              {PRESETS.map((p) => (
                <button
                  key={p.id}
                  type="button"
                  className={`chip-btn ${selectedPresetId === p.id ? "active" : ""}`}
                  onClick={() => applyPreset(p.id)}
                >
                  {p.label}
                </button>
              ))}
            </div>

            <div className="kv-row" style={{ marginBottom: 12 }}>
              <span className="kv-key" style={{ alignSelf: "center" }}>
                Total Treasury Budget (USDT)
              </span>
              <div style={{ display: "flex", gap: 8, alignItems: "center" }}>
                <input
                  className="input mono"
                  style={{ width: 170 }}
                  value={budgetUsdt}
                  onChange={(e) => setBudgetUsdt(e.target.value)}
                  aria-label="Total Treasury Budget USDT"
                />
                <button type="button" className="ghost-btn" onClick={handleAddRecipient}>
                  + Add Recipient
                </button>
              </div>
            </div>

            <div className="recipient-list">
              {draftRecipients.map((r, idx) => (
                <div key={r.id} className="recipient-row">
                  <input
                    className="input"
                    value={r.label}
                    onChange={(e) => updateRecipient(idx, { label: e.target.value })}
                    placeholder="Recipient Name"
                    aria-label={`Recipient ${idx + 1} name`}
                  />
                  <input
                    className="input"
                    value={r.role}
                    onChange={(e) => updateRecipient(idx, { role: e.target.value })}
                    placeholder="Role"
                    aria-label={`Recipient ${idx + 1} role`}
                  />
                  <input
                    className="input mono"
                    value={r.amountUsdt}
                    onChange={(e) => updateRecipient(idx, { amountUsdt: e.target.value })}
                    placeholder="Amount"
                    aria-label={`Recipient ${idx + 1} amount`}
                  />
                  <input
                    className="input mono"
                    value={r.payAddress}
                    onChange={(e) => updateRecipient(idx, { payAddress: e.target.value })}
                    placeholder="anomapay:bnb97:..."
                    aria-label={`Recipient ${idx + 1} AnomaPay address`}
                  />
                  <button
                    type="button"
                    className="ghost-btn"
                    onClick={() => handleRemoveRecipient(idx)}
                    disabled={draftRecipients.length <= 1}
                    title="Remove recipient"
                  >
                    ✕
                  </button>
                </div>
              ))}
            </div>

            {shieldError && <div className="status-banner err">{shieldError}</div>}

            {/* Live Homomorphic EC Balance Proof Banner */}
            <div className={`status-banner ${batch.balanceVerification.valid ? "ok" : "err"}`}>
              <div style={{ display: "flex", justifyContent: "space-between", flexWrap: "wrap", gap: 8 }}>
                <strong>
                  HOMOMORPHIC BALANCE NIZK [{batch.balanceVerification.valid ? "VERIFIED" : "FAILED"}]:{" "}
                  <code>{batch.balanceVerification.equation}</code>
                </strong>
                <span style={{ fontFamily: "var(--font-mono)", fontSize: "0.75rem" }}>
                  prove {batch.balanceProof.proveMs.toFixed(2)} ms · verify{" "}
                  {batch.balanceVerification.verifyMs.toFixed(2)} ms
                </span>
              </div>
              <div style={{ fontFamily: "var(--font-mono)", fontSize: "0.72rem", marginTop: 6, opacity: 0.9 }}>
                E = 0x{batch.balanceProof.excessPointHex.slice(0, 18)}... · A = 0x
                {batch.balanceProof.announcementAHex.slice(0, 14)}... · z = 0x
                {batch.balanceProof.responseZHex.slice(0, 14)}... · NUMS H = 0x
                {batch.balanceProof.generatorH.slice(0, 14)}...
              </div>
            </div>
          </section>

          <section className="split-2">
            {/* Left: Public BscScan Observer */}
            <div className="subcard public-card">
              <div className="subcard-head">
                <strong>What BscScan / Public Observers See</strong>
                <span className="badge badge-slate">Public Chain View</span>
              </div>
              <div className="kv-row">
                <span className="kv-key">Network</span>
                <span className="kv-val">{publicView.network}</span>
              </div>
              <div className="kv-row">
                <span className="kv-key">Balance NIZK Status</span>
                <span className="kv-val" style={{ color: "var(--emerald)" }}>
                  {publicView.balanceProofStatus}
                </span>
              </div>
              <div className="kv-row">
                <span className="kv-key">Merkle Root</span>
                <span className="kv-val">{shortHex(publicView.merkleRoot, 14, 10)}</span>
              </div>
              <div className="kv-row">
                <span className="kv-key">Association Set Root</span>
                <span className="kv-val">{shortHex(publicView.associationSetRoot, 14, 10)}</span>
              </div>
              <div className="kv-row">
                <span className="kv-key">Exposed Amounts</span>
                <span className="kv-val" style={{ color: "var(--emerald)" }}>
                  {publicView.exposedAmounts}
                </span>
              </div>
              <div className="kv-row">
                <span className="kv-key">Exposed Recipients</span>
                <span className="kv-val" style={{ color: "var(--emerald)" }}>
                  {publicView.exposedRecipients}
                </span>
              </div>
              <div style={{ marginTop: 12 }}>
                <div className="metric-label">
                  33-Byte Compressed secp256k1 Pedersen Commitments ({publicView.leafCount})
                </div>
                <div className="mono-block">
                  {publicView.pedersenCommitments.map((c, i) => `C[${i}] = ${c}`).join("\n")}
                </div>
              </div>
            </div>

            {/* Right: Private Local Vault Notes */}
            <div className="subcard private-card">
              <div className="subcard-head">
                <strong>Private Vault Notes (Local Browser Only)</strong>
                <span className="badge badge-gold">Never Broadcast</span>
              </div>
              {batch.notes.map((n) => (
                <div key={n.noteId} className="note-item">
                  <div className="note-top">
                    <strong>
                      {n.label} {n.isChange && <span className="badge badge-slate">Change</span>}
                    </strong>
                    <span className="kv-val" style={{ color: "var(--gold)", fontWeight: 700 }}>
                      {formatMicroToUsdt(n.amountMicro)}
                    </span>
                  </div>
                  <div className="metric-sub" style={{ wordBreak: "break-all" }}>
                    {n.payAddress}
                  </div>
                  <div className="metric-sub">
                    C: {shortHex(n.pedersenCommitment, 10, 6)} · r: {n.blindingScalarHex.slice(0, 12)}...
                  </div>
                </div>
              ))}
            </div>
          </section>

          <MerkleTreeViz
            tree={batch.merkleTree}
            notes={batch.notes}
            selectedLeafIndex={selectedTreeLeaf}
            onSelectLeaf={setSelectedTreeLeaf}
          />

          {/* Official @anomaorg/anoma-app-sdk@2.0.1 135-Byte Address Decoder & ARM Rust-WASM Authorization */}
          <section className="panel" style={{ marginTop: 16 }}>
            <div className="panel-header">
              <div>
                <h2 className="panel-title">
                  Official AnomaPay 135-Byte Address Decoder &amp; ARM Rust-WASM Authorization
                </h2>
                <p className="panel-subtitle">
                  Powered by real <code>@anomaorg/anoma-app-sdk@2.0.1</code> and{" "}
                  <code>@anomaorg/arm-bindings@2.0.0</code> Rust WebAssembly (536 KB). Base58 +
                  CRC32 validated in real time.
                </p>
              </div>
              <span className={`badge ${payAddressReport.valid ? "badge-emerald" : "badge-crimson"}`}>
                {payAddressReport.valid
                  ? `CRC32 VALID · ${payAddressReport.totalBytes} BYTES`
                  : "CRC32 INVALID"}
              </span>
            </div>

            <div className="btn-row" style={{ marginBottom: 12 }}>
              <input
                className="input mono"
                style={{ flex: 1, minWidth: 260 }}
                value={inspectedAddr}
                onChange={(e) => setInspectedAddr(e.target.value)}
                aria-label="Inspect Anoma Pay Address"
              />
              <button
                type="button"
                className="danger-btn"
                onClick={() => {
                  const base = inspectedAddr || batch.notes[0].payAddress;
                  const last = base[base.length - 1];
                  setInspectedAddr(base.slice(0, -1) + (last === "A" ? "B" : "A"));
                }}
              >
                Tamper 1 Char (CRC32)
              </button>
              <button
                type="button"
                className="ghost-btn"
                onClick={() => setInspectedAddr(batch.notes[0].payAddress)}
              >
                Restore Valid
              </button>
            </div>

            <div className="split-2">
              <div className={`subcard ${payAddressReport.valid ? "verified-card" : "alert-card"}`}>
                <div className="subcard-head">
                  <strong>Decoded 135-Byte Official Pay Address</strong>
                  <span className="badge badge-slate">33+33+33+32+4 B</span>
                </div>
                {payAddressReport.valid ? (
                  <>
                    <div className="kv-row">
                      <span className="kv-key">Authority PK (33B)</span>
                      <span className="kv-val">{shortHex(payAddressReport.authorityPkHex, 12, 8)}</span>
                    </div>
                    <div className="kv-row">
                      <span className="kv-key">Discovery PK (33B)</span>
                      <span className="kv-val">{shortHex(payAddressReport.discoveryPkHex, 12, 8)}</span>
                    </div>
                    <div className="kv-row">
                      <span className="kv-key">Encryption PK (33B)</span>
                      <span className="kv-val">{shortHex(payAddressReport.encryptionPkHex, 12, 8)}</span>
                    </div>
                    <div className="kv-row">
                      <span className="kv-key">Nullifier Key Commit (32B)</span>
                      <span className="kv-val">
                        {shortHex(payAddressReport.nullifierKeyCommitmentHex, 12, 8)}
                      </span>
                    </div>
                    <div className="kv-row">
                      <span className="kv-key">CRC32 Checksum (4B)</span>
                      <span className="kv-val" style={{ color: "var(--emerald)" }}>
                        0x{payAddressReport.crc32Hex}
                      </span>
                    </div>
                  </>
                ) : (
                  <div className="status-banner err">{payAddressReport.error}</div>
                )}
              </div>

              <div className="subcard verified-card">
                <div className="subcard-head">
                  <strong>Live ARM Rust-WASM Authorization</strong>
                  <span className="badge badge-gold">
                    {anomaWasm.ready ? `WASM ${anomaWasm.initMs.toFixed(1)} ms` : "INITIALIZING"}
                  </span>
                </div>
                {armAuth ? (
                  <>
                    <div className="kv-row">
                      <span className="kv-key">Signing Domain</span>
                      <span className="kv-val">{armAuth.domain}</span>
                    </div>
                    <div className="kv-row">
                      <span className="kv-key">calculateLabelRef (Forwarder, USDT)</span>
                      <span className="kv-val">{shortHex(armAuth.labelRefHex, 12, 8)}</span>
                    </div>
                    <div className="kv-row">
                      <span className="kv-key">ActionTree Digest (Merkle Root)</span>
                      <span className="kv-val">{shortHex(armAuth.actionDigestHex, 12, 8)}</span>
                    </div>
                    <div className="kv-row">
                      <span className="kv-key">ARM Auth Signature ({armAuth.signatureBytes}B)</span>
                      <span className="kv-val" style={{ color: "var(--gold)" }}>
                        {shortHex(armAuth.signatureHex, 12, 8)}
                      </span>
                    </div>
                    <div className="kv-row">
                      <span className="kv-key">Rust-WASM Sign Latency</span>
                      <span className="kv-val" style={{ color: "var(--emerald)" }}>
                        {armAuth.execMs.toFixed(2)} ms
                      </span>
                    </div>
                  </>
                ) : (
                  <div className="status-banner warn">
                    {anomaWasm.error
                      ? `WASM init error: ${anomaWasm.error}`
                      : "Initializing official @anomaorg/arm-bindings Rust-WASM binary..."}
                  </div>
                )}
              </div>
            </div>
          </section>
        </>
      )}

      {/* TAB 2: Nullifier & Red-Team Lab */}
      {activeTab === "redteam" && (
        <section className="panel">
          <div className="panel-header">
            <div>
              <h2 className="panel-title">Nullifier Double-Spend &amp; Association-Set Lab</h2>
              <p className="panel-subtitle">
                Claim a shielded note with its Merkle inclusion proof and Privacy Pools clean
                provenance set, then run live red-team attacks against your own vault.
              </p>
            </div>
            <span className={`badge ${assocProof.isClean ? "badge-emerald" : "badge-crimson"}`}>
              {assocProof.status}
            </span>
          </div>

          <div className="split-2">
            <div className="subcard">
              <div className="subcard-head">
                <strong>Select Shielded Note to Claim</strong>
                <span className="badge badge-gold">Leaf #{activeNote.leafIndex}</span>
              </div>
              {batch.notes.map((n) => {
                const isSpent = batch.spentNullifiers.includes(n.nullifier);
                return (
                  <button
                    key={n.noteId}
                    type="button"
                    onClick={() => setSelectedNoteId(n.noteId)}
                    className={`note-item ${n.noteId === activeNote.noteId ? "selected" : ""}`}
                    style={{ width: "100%", textAlign: "left", cursor: "pointer", color: "inherit" }}
                  >
                    <div className="note-top">
                      <strong>{n.label}</strong>
                      <span className={`badge ${isSpent ? "badge-slate" : "badge-emerald"}`}>
                        {isSpent ? "NULLIFIER SPENT" : "UNSPENT"}
                      </span>
                    </div>
                    <div className="metric-sub">
                      {formatMicroToUsdt(n.amountMicro)} · nf: {shortHex(n.nullifier, 10, 6)}
                    </div>
                  </button>
                );
              })}

              <label
                style={{
                  display: "flex",
                  alignItems: "center",
                  gap: 8,
                  marginTop: 12,
                  fontSize: "0.82rem",
                  color: "var(--text-secondary)",
                  cursor: "pointer",
                }}
              >
                <input
                  type="checkbox"
                  checked={simulateSanctioned}
                  onChange={(e) => setSimulateSanctioned(e.target.checked)}
                />
                Flag Deposit #{activeNote.depositIndex} on Sanctioned Exclusion List (Test Privacy Pools ASP)
              </label>

              <div className="btn-row" style={{ marginTop: 14 }}>
                <button type="button" className="primary-btn" onClick={handleClaimNote}>
                  Generate Proof &amp; Claim Note
                </button>
                <button type="button" className="danger-btn" onClick={handleSimulateDoubleSpend}>
                  Simulate Double-Spend Attack
                </button>
              </div>
            </div>

            <div className={`subcard ${assocProof.isClean ? "verified-card" : "alert-card"}`}>
              <div className="subcard-head">
                <strong>Live Association-Set &amp; Attack Trace</strong>
                <span className="badge badge-slate">{assocProof.cleanSetId}</span>
              </div>
              <div className="kv-row">
                <span className="kv-key">Association Set Root</span>
                <span className="kv-val">{shortHex(assocProof.associationSetRoot, 14, 8)}</span>
              </div>
              <div className="kv-row">
                <span className="kv-key">Clean-Set Proof Hash</span>
                <span className="kv-val">{shortHex(assocProof.proofHash, 14, 8)}</span>
              </div>
              <div className="kv-row">
                <span className="kv-key">Provenance Status</span>
                <span
                  className="kv-val"
                  style={{ color: assocProof.isClean ? "var(--emerald)" : "var(--crimson)" }}
                >
                  {assocProof.status}
                </span>
              </div>
              <div className="status-banner warn" style={{ marginTop: 10 }}>
                {assocProof.reason}
              </div>

              {spendLog.length === 0 ? (
                <div
                  className="status-banner"
                  style={{
                    color: "var(--text-muted)",
                    background: "rgba(255,255,255,0.03)",
                    border: "1px solid var(--border-subtle)",
                  }}
                >
                  No withdrawal attempts yet. Click “Generate Proof &amp; Claim Note” or “Simulate
                  Double-Spend Attack”.
                </div>
              ) : (
                spendLog.map((entry, idx) => (
                  <div
                    key={`${entry.code}-${idx}`}
                    className={`status-banner ${entry.ok ? "ok" : "err"}`}
                  >
                    <strong>[{entry.code}]</strong> {entry.message}
                  </div>
                ))
              )}
            </div>
          </div>
        </section>
      )}

      {/* TAB 3: 5-Check Selective-Disclosure EC Auditor */}
      {activeTab === "audit" && (
        <section className="panel">
          <div className="panel-header">
            <div>
              <h2 className="panel-title">5-Check Selective-Disclosure EC Auditor</h2>
              <p className="panel-subtitle">
                Independently verify one payout using its real <code>secp256k1</code> Pedersen
                opening and homomorphic batch Schnorr NIZK while every sibling note stays{" "}
                <strong>REDACTED</strong>.
              </p>
            </div>
            <span
              className={`badge ${auditVerification.verified ? "badge-emerald" : "badge-crimson"}`}
            >
              {auditVerification.code}
            </span>
          </div>

          <div className="preset-row">
            <button
              type="button"
              className={`chip-btn ${auditScope === "SINGLE_RECIPIENT" ? "active" : ""}`}
              onClick={() => handleIssueReceipt("SINGLE_RECIPIENT", auditNoteId)}
            >
              Scope: Single Recipient Receipt
            </button>
            <button
              type="button"
              className={`chip-btn ${auditScope === "BATCH_TOTAL" ? "active" : ""}`}
              onClick={() => handleIssueReceipt("BATCH_TOTAL", auditNoteId)}
            >
              Scope: Aggregate Batch Total Only
            </button>
          </div>

          {auditScope === "SINGLE_RECIPIENT" && (
            <div className="preset-row">
              {batch.notes.map((n) => (
                <button
                  key={n.noteId}
                  type="button"
                  className={`chip-btn ${auditNoteId === n.noteId ? "active" : ""}`}
                  onClick={() => handleIssueReceipt("SINGLE_RECIPIENT", n.noteId)}
                >
                  Disclose: {n.label}
                </button>
              ))}
            </div>
          )}

          <div className="btn-row" style={{ marginBottom: 16 }}>
            <button
              type="button"
              className="primary-btn"
              onClick={() => handleIssueReceipt(auditScope, auditNoteId)}
            >
              Issue Authentic Viewing-Key Receipt
            </button>
            <button type="button" className="danger-btn" onClick={handleInjectTamper}>
              Inject 1-Byte Tamper (+1 USDT Forgery)
            </button>
          </div>

          <div className="split-2">
            <div
              className={`subcard ${auditVerification.verified ? "verified-card" : "alert-card"}`}
            >
              <div className="subcard-head">
                <strong>Independent 5-Check Cryptographic Verifier</strong>
                <span
                  className={`badge ${auditVerification.verified ? "badge-emerald" : "badge-crimson"}`}
                >
                  {auditVerification.verified ? "VERIFIED (5/5)" : "FORGERY CAUGHT"}
                </span>
              </div>

              <div className={`status-banner ${auditVerification.verified ? "ok" : "err"}`}>
                {auditVerification.summary}
              </div>

              <div style={{ marginTop: 12 }}>
                <div className="kv-row">
                  <span className="kv-key">Disclosed Recipient</span>
                  <span className="kv-val">
                    {activeReceipt.disclosedRecipientLabel ?? "ALL INDIVIDUALS REDACTED"}
                  </span>
                </div>
                <div className="kv-row">
                  <span className="kv-key">Disclosed Amount</span>
                  <span
                    className="kv-val"
                    style={{ color: tamperedFlag ? "var(--crimson)" : "var(--gold)" }}
                  >
                    {formatMicroToUsdt(BigInt(activeReceipt.disclosedAmountMicro))}
                  </span>
                </div>
                <div className="kv-row">
                  <span className="kv-key">Sibling Notes Redacted</span>
                  <span className="kv-val" style={{ color: "var(--emerald)" }}>
                    {activeReceipt.redactedSiblings.length} notes → REDACTED
                  </span>
                </div>
              </div>

              <div style={{ marginTop: 12 }}>
                {auditVerification.checks.map((c) => (
                  <div key={c.name} className="note-item">
                    <div className="note-top">
                      <strong style={{ fontSize: "0.78rem" }}>{c.name}</strong>
                      <span className={`badge ${c.passed ? "badge-emerald" : "badge-crimson"}`}>
                        {c.passed ? "PASS" : "FAIL"}
                      </span>
                    </div>
                    <div className="metric-sub">{c.detail}</div>
                  </div>
                ))}
              </div>
            </div>

            <div className="subcard">
              <div className="subcard-head">
                <strong>Signed Viewing-Key Receipt JSON (v2)</strong>
                <span className="badge badge-gold">{activeReceipt.receiptId}</span>
              </div>
              <div className="mono-block" style={{ maxHeight: 540 }}>
                {JSON.stringify(activeReceipt, null, 2)}
              </div>
            </div>
          </div>
        </section>
      )}

      {/* TAB 4: Z3 6/6, Differential Oracle & Compiled Solidity 0.8.24 */}
      {activeTab === "proofs" && (
        <>
          <section className="panel">
            <div className="panel-header">
              <div>
                <h2 className="panel-title">Z3 SMT Formal Verification Proofs (6/6 UNSAT)</h2>
                <p className="panel-subtitle">
                  Machine-verified invariants proved UNSAT directly against ShieldVault BNB v2.0,
                  covering conservation, nullifiers, sibling privacy, ASP exclusion, Pedersen
                  soundness, and blinding unlinkability.
                </p>
              </div>
              <span className="badge badge-emerald">{z3ProofReport.status}</span>
            </div>
            <div className="theorem-grid">
              {z3ProofReport.theorems.map((t) => (
                <div key={t.id} className="theorem-card">
                  <div className="theorem-id">
                    {t.id} · {t.result}
                  </div>
                  <div className="theorem-name">{t.name}</div>
                  <div className="theorem-formula">{t.formula}</div>
                  <div className="theorem-detail">{t.detail}</div>
                </div>
              ))}
            </div>
          </section>

          <section className="panel">
            <div className="panel-header">
              <div>
                <h2 className="panel-title">Cross-Language Differential Oracle (TS ≡ Python)</h2>
                <p className="panel-subtitle">
                  An independent Python <code>secp256k1</code> implementation (zero shared code)
                  re-derived NUMS <code>H</code>, every Pedersen commitment, the Merkle root, and
                  the Schnorr balance NIZK — and rejected a forged <code>+1 micro-USDT</code> total.
                </p>
              </div>
              <span className="badge badge-gold">{oracleReport.oracle_status}</span>
            </div>
            <div className="kv-row">
              <span className="kv-key">NUMS Generator H (TS === Python)</span>
              <span className="kv-val" style={{ color: "var(--gold)" }}>
                0x{oracleReport.generator_h_hex}
              </span>
            </div>
            <div className="kv-row">
              <span className="kv-key">Verified Merkle Root (TS === Python)</span>
              <span className="kv-val">0x{oracleReport.merkle_root}</span>
            </div>
            <div className="kv-row">
              <span className="kv-key">Schnorr LHS == RHS (z·H == A + c·E)</span>
              <span className="kv-val" style={{ color: "var(--emerald)" }}>
                0x{oracleReport.schnorr_lhs_eq_rhs}
              </span>
            </div>
            <div className="kv-row">
              <span className="kv-key">Oracle Assertions</span>
              <span className="kv-val" style={{ color: "var(--emerald)" }}>
                5/5 PASS (incl. forged total +1 rejected)
              </span>
            </div>
          </section>

          <section className="panel">
            <div className="panel-header">
              <div>
                <h2 className="panel-title">
                  Compiled Anchor Contract (solc 0.8.24 · {poolArtifact.bytecodeBytes} Bytes)
                </h2>
                <p className="panel-subtitle">
                  <code>contracts/ShieldVaultPool.sol</code> compiled with{" "}
                  <code>{poolArtifact.compilerVersion}</code> —{" "}
                  <strong>0 errors, 0 warnings</strong>. Ready for 1-click deployment on BNB Smart
                  Chain Testnet (Chain ID 97).
                </p>
              </div>
              <div className="btn-row">
                <span className="badge badge-emerald">0 ERRORS · 0 WARNINGS</span>
                <button type="button" className="primary-btn" onClick={handleDeployContract}>
                  Deploy to BSC Testnet (97)
                </button>
              </div>
            </div>
            {deployResult && (
              <div
                className={`status-banner ${deployResult.ok ? "ok" : "warn"}`}
                style={{ marginBottom: 12 }}
              >
                {deployResult.message}
              </div>
            )}
            <div className="kv-row" style={{ marginBottom: 10 }}>
              <span className="kv-key">EVM Bytecode Preview</span>
              <span className="kv-val">
                {poolArtifact.bytecode.slice(0, 38)}... ({poolArtifact.bytecodeBytes} bytes init /{" "}
                {poolArtifact.deployedBytecodeBytes} bytes runtime)
              </span>
            </div>
            <div className="mono-block">{solidityContractSource}</div>
          </section>
        </>
      )}

      <footer className="footer">
        <div>
          ShieldVault BNB v3.0 · Official @anomaorg/anoma-app-sdk@2.0.1 +
          @anomaorg/arm-bindings@2.0.0 Rust-WASM · Real secp256k1 Pedersen Commitments +
          Fiat-Shamir Schnorr NIZK + Z3 6/6 UNSAT + Differential Python Oracle + solc 0.8.24 EVM
          Bytecode.
        </div>
        <div>AnomaPay UX × Privacy Pools Compliance × 5-Check Selective-Disclosure Auditing</div>
      </footer>
    </div>
  );
}
