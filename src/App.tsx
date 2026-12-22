import { useMemo, useState } from "react";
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
  getInitialWalletState,
  type WalletState,
} from "./core/bscWallet";
import solidityContractSource from "../contracts/ShieldVaultPool.sol?raw";
import z3ProofReport from "../verification/z3-proof-report.json";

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

  const [selectedPresetId, setSelectedPresetId] = useState<string>(PRESETS[0].id);
  const [budgetUsdt, setBudgetUsdt] = useState<string>(PRESETS[0].budgetUsdt);
  const [draftRecipients, setDraftRecipients] = useState<RecipientDraft[]>(PRESETS[0].recipients);
  const [shieldError, setShieldError] = useState<string | null>(null);
  const [batchNonce, setBatchNonce] = useState<string>("genesis-bnb97-2026");

  const [batch, setBatch] = useState<ShieldedBatch>(() =>
    buildBatchFromDrafts(
      PRESETS[0].label,
      PRESETS[0].budgetUsdt,
      PRESETS[0].recipients,
      "genesis-bnb97-2026"
    )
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

  function applyPreset(presetId: string) {
    const preset = PRESETS.find((p) => p.id === presetId);
    if (!preset) return;
    setSelectedPresetId(preset.id);
    setBudgetUsdt(preset.budgetUsdt);
    setDraftRecipients(preset.recipients);
    setShieldError(null);

    const nextNonce = `${preset.id}-v1`;
    setBatchNonce(nextNonce);
    const nextBatch = buildBatchFromDrafts(
      preset.label,
      preset.budgetUsdt,
      preset.recipients,
      nextNonce
    );
    setBatch(nextBatch);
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
    // If not spent yet, spend cleanly once first so replay attack is deterministic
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
        disclosedAmountMicro: (currentVal + 1_000_000n).toString(), // +1 USDT forged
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
              ShieldVault BNB
              <span className="brand-tag">AnomaPay × Privacy Pools</span>
            </div>
            <div className="brand-sub">
              Confidential Multi-Recipient Payroll &amp; Selective-Disclosure Audit Workbench
            </div>
          </div>
        </div>
        <div className="topbar-right">
          <span className="proof-pill">Z3 {z3ProofReport.status}</span>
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
          <div className="hero-eyebrow">BNB Chain Privacy Hackathon · HackQuest 2026–2027</div>
          <h1 className="hero-title">
            Private Payroll on <span>BNB Chain</span>.<br />
            Auditable Without Exposing Your Team.
          </h1>
          <p className="hero-desc">
            Shield multi-recipient USDT payouts behind AnomaPay pay-addresses and SHA-256 Merkle
            commitments, block double-spends and sanctioned deposits with Privacy Pools association
            sets, and issue selective-disclosure viewing-key receipts where sibling salaries stay{" "}
            <strong>REDACTED</strong>.
          </p>
          <div className="wallet-status-line">{wallet.message}</div>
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
          <div className="metric-label">Pool Merkle Root</div>
          <div className="metric-value">{shortHex(batch.merkleTree.root, 12, 8)}</div>
          <div className="metric-sub">{batch.notes.length} opaque SHA-256 note commitments</div>
        </div>
        <div className="metric-card">
          <div className="metric-label">Spent Nullifiers</div>
          <div className="metric-value">{batch.spentNullifiers.length}</div>
          <div className="metric-sub">Replay double-spends blocked deterministically</div>
        </div>
        <div className="metric-card">
          <div className="metric-label">Public Exposure</div>
          <div className="metric-value emerald">0 Leaked</div>
          <div className="metric-sub">Amounts &amp; identities hidden from BscScan</div>
        </div>
      </section>

      {/* Navigation Tabs */}
      <nav className="tabs-bar" aria-label="ShieldVault Workbench Sections">
        <button
          type="button"
          className={`tab-btn ${activeTab === "shield" ? "active" : ""}`}
          onClick={() => setActiveTab("shield")}
        >
          1. Shield &amp; Public X-Ray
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
          3. Selective-Disclosure Auditor
        </button>
        <button
          type="button"
          className={`tab-btn ${activeTab === "proofs" ? "active" : ""}`}
          onClick={() => setActiveTab("proofs")}
        >
          4. Z3 Proofs &amp; Solidity Anchor
        </button>
      </nav>

      {/* TAB 1: Shield & X-Ray */}
      {activeTab === "shield" && (
        <>
          <section className="panel">
            <div className="panel-header">
              <div>
                <h2 className="panel-title">Shielded Payroll Studio</h2>
                <p className="panel-subtitle">
                  Configure recipients with checksummed AnomaPay pay-addresses and mint a fresh
                  shielded Merkle batch with exact integer micro-USDT conservation.
                </p>
              </div>
              <div className="btn-row">
                <span className="badge badge-gold">{batch.batchId}</span>
                <button type="button" className="primary-btn" onClick={handleShieldBatch}>
                  Shield Batch &amp; Mint Merkle Root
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
                <span className="kv-key">Tx Hash</span>
                <span className="kv-val">{shortHex(publicView.txHashPreview, 14, 10)}</span>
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
                <div className="metric-label">Opaque On-Chain Commitments ({publicView.leafCount})</div>
                <div className="mono-block">
                  {publicView.commitments.map((c, i) => `leaf[${i}] = ${c}`).join("\n")}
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
                    commit: {shortHex(n.commitment, 12, 8)} · salt: {n.blindingSalt.slice(0, 12)}...
                  </div>
                </div>
              ))}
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
                <div className="status-banner" style={{ color: "var(--text-muted)", background: "rgba(255,255,255,0.03)", border: "1px solid var(--border-subtle)" }}>
                  No withdrawal attempts yet. Click “Generate Proof &amp; Claim Note” or “Simulate Double-Spend Attack”.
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

      {/* TAB 3: Selective-Disclosure Auditor */}
      {activeTab === "audit" && (
        <section className="panel">
          <div className="panel-header">
            <div>
              <h2 className="panel-title">Selective-Disclosure Auditor Viewing Key</h2>
              <p className="panel-subtitle">
                Give tax authorities or DAO auditors cryptographic proof of a single payout or total
                treasury spend while sibling recipients remain cryptographically REDACTED.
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
                <strong>Independent Auditor Verifier</strong>
                <span
                  className={`badge ${auditVerification.verified ? "badge-emerald" : "badge-crimson"}`}
                >
                  {auditVerification.verified ? "VERIFIED" : "TAMPER DETECTED"}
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
                  <span className="kv-val" style={{ color: tamperedFlag ? "var(--crimson)" : "var(--gold)" }}>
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
                      <strong style={{ fontSize: "0.8rem" }}>{c.name}</strong>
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
                <strong>Signed Viewing-Key Receipt JSON</strong>
                <span className="badge badge-gold">{activeReceipt.receiptId}</span>
              </div>
              <div className="mono-block">{JSON.stringify(activeReceipt, null, 2)}</div>
            </div>
          </div>
        </section>
      )}

      {/* TAB 4: Z3 Proofs & Solidity Anchor */}
      {activeTab === "proofs" && (
        <>
          <section className="panel">
            <div className="panel-header">
              <div>
                <h2 className="panel-title">Z3 SMT Formal Verification Proofs</h2>
                <p className="panel-subtitle">
                  Machine-verified theorems proved UNSAT (zero counterexamples) directly against the
                  ShieldVault BNB transition rules, plus 200-run fast-check fuzz tests.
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
                <h2 className="panel-title">BNB Chain Testnet Anchor Contract (Solidity 0.8.24)</h2>
                <p className="panel-subtitle">
                  <code>contracts/ShieldVaultPool.sol</code> stores only opaque note commitments,
                  Merkle roots, association-set roots, nullifiers, and audit receipt hashes.
                </p>
              </div>
              <span className="badge badge-gold">Chain ID 97</span>
            </div>
            <div className="mono-block">{solidityContractSource}</div>
          </section>
        </>
      )}

      <footer className="footer">
        <div>
          ShieldVault BNB · Built 100% fresh for the BNB Chain Privacy Hackathon (HackQuest · Dec
          2026) · Zero mock proofs: real client-side SHA-256 Merkle engine + Z3 SMT proofs.
        </div>
        <div>AnomaPay UX × Privacy Pools Compliance × Selective-Disclosure Auditing</div>
      </footer>
    </div>
  );
}
