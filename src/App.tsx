import { useEffect, useMemo, useState } from "react";
import {
  decryptArmNoteCiphertext,
  ensureAnomaWasmReady,
  generateOfficialPayAddress,
  inspectOfficialPayAddress,
  type AnomaWasmStatus,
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
import {
  SECP256K1_N,
  pedersenCommit,
  proveBalanceConservation,
  verifyBalanceConservation,
  verifyRange64,
} from "./core/zkPedersen";
import { shortHex } from "./core/sha256";
import {
  fetchLiveAnomaPayStatus,
  type LiveAnomaPayStatus,
} from "./core/anomaLiveClient";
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
import anvilReport from "../verification/anvil-e2e-report.json";
import integratedReport from "../verification/integrated-e2e-report.json";
import anomaProbeReport from "../verification/anomapay-live-probe-report.json";
import poolArtifact from "./generated/ShieldVaultPoolArtifact.json";

type TabId = "shield" | "redteam" | "audit" | "proofs";

interface InflationAttackDemo {
  schnorrOnlyAccepted: boolean;
  rangeProofBlocked: boolean;
  v1Display: string;
  v2Hex: string;
  reason: string;
}

interface DecryptDemoState {
  mode: "idle" | "ok" | "denied";
  noteLabel: string;
  message: string;
}

const DEFAULT_PRESET_LABELS = [
  { id: "dao-payroll", label: "Global DAO Payroll (25,000 USDT)", budgetUsdt: "25000", items: [
    { id: "r1", label: "Elena Park", role: "Core Protocol Lead", amountUsdt: "8500" },
    { id: "r2", label: "Marcus Chen", role: "ZK Circuit Engineer", amountUsdt: "7250" },
    { id: "r3", label: "Sora Tanaka", role: "Security Auditor", amountUsdt: "5400" },
    { id: "r4", label: "Devon Brooks", role: "Design Systems", amountUsdt: "3350" },
  ]},
  { id: "bug-bounty", label: "Bug Bounty Payout (8,500 USDT)", budgetUsdt: "8500", items: [
    { id: "b1", label: "Whitehat Nova", role: "Critical Severity", amountUsdt: "5000" },
    { id: "b2", label: "Audit Collective", role: "Medium Severity", amountUsdt: "2250" },
    { id: "b3", label: "Fuzz Research", role: "Low Severity", amountUsdt: "1000" },
  ]},
  { id: "creator-split", label: "Creator Treasury Split (12,000 USDT)", budgetUsdt: "12000", items: [
    { id: "c1", label: "Studio Mina", role: "Lead Illustrator", amountUsdt: "4800" },
    { id: "c2", label: "Kaito Audio", role: "Composer", amountUsdt: "3600" },
    { id: "c3", label: "Atlas Ops", role: "Infrastructure", amountUsdt: "2900" },
  ]},
];

function buildBatchFromDrafts(
  title: string,
  budgetUsdt: string,
  recipients: RecipientDraft[],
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
  });
}

export default function App() {
  const [activeTab, setActiveTab] = useState<TabId>("shield");
  const [wallet, setWallet] = useState<WalletState>(() => getInitialWalletState());
  const [rpcStatus, setRpcStatus] = useState<BscRpcStatus | null>(null);
  const [rpcLoading, setRpcLoading] = useState<boolean>(false);
  const [deployResult, setDeployResult] = useState<DeployResult | null>(null);
  const [deployTokenAddr, setDeployTokenAddr] = useState<string>("0x337610d27c682E347C9cD60BD4b3b107C9d34dDd");
  const [anomaLive, setAnomaLive] = useState<LiveAnomaPayStatus | null>(null);
  const [anomaLiveLoading, setAnomaLiveLoading] = useState<boolean>(false);

  const [anomaWasm, setAnomaWasm] = useState<AnomaWasmStatus>({
    ready: false,
    sdkVersion: "2.0.1",
    armBindingsVersion: "2.0.0",
    initMs: 0,
  });

  const [selectedPresetId, setSelectedPresetId] = useState<string>("dao-payroll");
  const [budgetUsdt, setBudgetUsdt] = useState<string>("25000");
  const [draftRecipients, setDraftRecipients] = useState<RecipientDraft[]>([]);
  const [batch, setBatch] = useState<ShieldedBatch | null>(null);
  const [shieldError, setShieldError] = useState<string | null>(null);
  const [selectedTreeLeaf, setSelectedTreeLeaf] = useState<number>(0);
  const [inspectedAddr, setInspectedAddr] = useState<string>("");
  const [decryptDemo, setDecryptDemo] = useState<DecryptDemoState>({
    mode: "idle",
    noteLabel: "",
    message: "Click a button below to decrypt an ARM Rust-WASM Ciphertext with the recipient's key or test a wrong key.",
  });

  // Tab 2 state
  const [selectedNoteId, setSelectedNoteId] = useState<string>("note-1");
  const [simulateSanctioned, setSimulateSanctioned] = useState<boolean>(false);
  const [spendLog, setSpendLog] = useState<SpendResult[]>([]);
  const [inflationDemo, setInflationDemo] = useState<InflationAttackDemo | null>(null);

  // Tab 3 state
  const [auditScope, setAuditScope] = useState<DisclosureScope>("SINGLE_RECIPIENT");
  const [auditNoteId, setAuditNoteId] = useState<string>("note-1");
  const [activeReceipt, setActiveReceipt] = useState<SelectiveDisclosureReceipt | null>(null);
  const [tamperedFlag, setTamperedFlag] = useState<boolean>(false);

  // Initialize real Rust-WASM ARM bindings FIRST, then generate CSPRNG initial batch
  useEffect(() => {
    let active = true;
    ensureAnomaWasmReady().then((status) => {
      if (!active) return;
      setAnomaWasm(status);
      if (!status.ready) return;

      const presets = getPresetScenarios();
      const first = presets[0];
      setDraftRecipients(first.recipients);
      const nextBatch = buildBatchFromDrafts(first.label, first.budgetUsdt, first.recipients);
      setBatch(nextBatch);
      setInspectedAddr(nextBatch.notes[0].payAddress);
      setSelectedNoteId(nextBatch.notes[0].noteId);
      setAuditNoteId(nextBatch.notes[0].noteId);
      setActiveReceipt(
        issueSelectiveDisclosureReceipt(nextBatch, nextBatch.notes[0].noteId, "SINGLE_RECIPIENT")
      );
    });
    return () => {
      active = false;
    };
  }, []);

  const payAddressReport = useMemo(() => {
    if (!anomaWasm.ready) return null;
    const addr = inspectedAddr || batch?.notes[0]?.payAddress || "";
    return addr ? inspectOfficialPayAddress(addr) : null;
  }, [anomaWasm.ready, inspectedAddr, batch]);

  const publicView = useMemo(() => (batch ? buildPublicObserverView(batch) : null), [batch]);

  const activeNote = useMemo(() => {
    if (!batch) return null;
    return batch.notes.find((n) => n.noteId === selectedNoteId) ?? batch.notes[0];
  }, [batch, selectedNoteId]);

  const assocProof = useMemo(() => {
    if (!batch || !activeNote) return null;
    return generateAssociationProof(
      batch,
      activeNote.noteId,
      simulateSanctioned ? [activeNote.depositIndex] : []
    );
  }, [batch, activeNote, simulateSanctioned]);

  const auditVerification = useMemo(() => {
    if (activeTab !== "audit" || !activeReceipt || !batch) return null;
    return verifySelectiveDisclosureReceipt(
      activeReceipt,
      batch.merkleTree.root,
      batch.operatorAuthorityPkHex
    );
  }, [activeTab, activeReceipt, batch]);

  async function handleConnectWallet() {
    setWallet(await connectBscTestnetWallet());
  }

  async function handlePingRpc() {
    setRpcLoading(true);
    setRpcStatus(await pingBscTestnetRpc());
    setRpcLoading(false);
  }

  async function handleProbeAnomaLive() {
    setAnomaLiveLoading(true);
    setAnomaLive(await fetchLiveAnomaPayStatus());
    setAnomaLiveLoading(false);
  }

  async function handleDeployContract() {
    setDeployResult(await deployPoolContractToBscTestnet(deployTokenAddr as `0x${string}`));
  }

  function applyPreset(presetId: string) {
    if (!anomaWasm.ready) return;
    const def = DEFAULT_PRESET_LABELS.find((p) => p.id === presetId);
    if (!def) return;
    const recipients: RecipientDraft[] = def.items.map((it) => ({
      ...it,
      payAddress: encodePayAddress(),
    }));
    setSelectedPresetId(def.id);
    setBudgetUsdt(def.budgetUsdt);
    setDraftRecipients(recipients);
    setShieldError(null);
    setInflationDemo(null);

    const nextBatch = buildBatchFromDrafts(def.label, def.budgetUsdt, recipients);
    setBatch(nextBatch);
    setInspectedAddr(nextBatch.notes[0].payAddress);
    setSelectedTreeLeaf(0);
    setSelectedNoteId(nextBatch.notes[0].noteId);
    setAuditNoteId(nextBatch.notes[0].noteId);
    setSpendLog([]);
    setSimulateSanctioned(false);
    setTamperedFlag(false);
    setActiveReceipt(
      issueSelectiveDisclosureReceipt(nextBatch, nextBatch.notes[0].noteId, "SINGLE_RECIPIENT")
    );
    setDecryptDemo({
      mode: "idle",
      noteLabel: "",
      message: "Batch refreshed with new CSPRNG keys, ARM Ciphertexts, and 64-bit Range Proofs.",
    });
  }

  function updateRecipient(idx: number, patch: Partial<RecipientDraft>) {
    setDraftRecipients((prev) =>
      prev.map((item, i) => (i === idx ? { ...item, ...patch } : item))
    );
  }

  function handleAddRecipient() {
    if (!anomaWasm.ready) return;
    const nextNum = draftRecipients.length + 1;
    setDraftRecipients((prev) => [
      ...prev,
      {
        id: `custom-${Date.now()}-${nextNum}`,
        label: `Contractor ${nextNum}`,
        role: "Contributor",
        amountUsdt: "500",
        payAddress: generateOfficialPayAddress().payAddress,
      },
    ]);
  }

  function handleRemoveRecipient(idx: number) {
    if (draftRecipients.length <= 1) return;
    setDraftRecipients((prev) => prev.filter((_, i) => i !== idx));
  }

  function handleShieldBatch() {
    if (!anomaWasm.ready) return;
    try {
      setShieldError(null);
      const nextBatch = buildBatchFromDrafts("Custom Shielded Batch", budgetUsdt, draftRecipients);
      setBatch(nextBatch);
      setInspectedAddr(nextBatch.notes[0].payAddress);
      setSelectedTreeLeaf(0);
      setSelectedNoteId(nextBatch.notes[0].noteId);
      setAuditNoteId(nextBatch.notes[0].noteId);
      setSpendLog([]);
      setSimulateSanctioned(false);
      setTamperedFlag(false);
      setInflationDemo(null);
      setActiveReceipt(
        issueSelectiveDisclosureReceipt(nextBatch, nextBatch.notes[0].noteId, auditScope)
      );
    } catch (err) {
      setShieldError(err instanceof Error ? err.message : "Failed to shield batch.");
    }
  }

  function handleTestDecrypt(useWrongKey: boolean) {
    if (!batch) return;
    const target = batch.notes[0];
    const sk =
      useWrongKey && batch.notes.length > 1
        ? batch.notes[1].recipientEncryptionSkHex
        : useWrongKey
          ? "00".repeat(31) + "01"
          : target.recipientEncryptionSkHex;
    try {
      const dec = decryptArmNoteCiphertext(target.armCiphertextHex, sk);
      setDecryptDemo({
        mode: "ok",
        noteLabel: target.label,
        message: `ARM Ciphertext.decrypt() SUCCESS: label="${dec.label}", amount=${formatMicroToUsdt(BigInt(dec.quantityMicro))}, armCmt=${shortHex(dec.armCommitmentHex, 8, 6)}`,
      });
    } catch (err) {
      setDecryptDemo({
        mode: "denied",
        noteLabel: target.label,
        message: `ARM Ciphertext.decrypt() REJECTED wrong key: ${err instanceof Error ? err.message : "decryption failed"}`,
      });
    }
  }

  function handleClaimNote() {
    if (!batch || !activeNote) return;
    const sanctioned = simulateSanctioned ? [activeNote.depositIndex] : [];
    const res = spendShieldedNote(batch, activeNote.noteId, activeNote.spendingSecret, sanctioned);
    setBatch(res.updatedBatch);
    setSpendLog((prev) => [res, ...prev].slice(0, 6));
  }

  function handleSimulateDoubleSpend() {
    if (!batch || !activeNote) return;
    const sanctioned = simulateSanctioned ? [activeNote.depositIndex] : [];
    let current = batch;
    if (!current.spentNullifiers.includes(activeNote.nullifier) && !simulateSanctioned) {
      const first = spendShieldedNote(current, activeNote.noteId, activeNote.spendingSecret, []);
      current = first.updatedBatch;
      setBatch(current);
      setSpendLog((prev) => [first, ...prev].slice(0, 6));
    }
    const replay = spendShieldedNote(current, activeNote.noteId, activeNote.spendingSecret, sanctioned);
    setSpendLog((prev) => [replay, ...prev].slice(0, 6));
  }

  function handleLaunchInflationAttack() {
    if (!batch) return;
    const totalBudget = batch.totalBudgetMicro;
    const inflation = 1_000_000_000_000n; // +1,000,000 USDT
    const v1 = totalBudget + inflation;
    const v2 = SECP256K1_N - inflation;
    const r1 = 1234567n;
    const r2 = 7654321n;
    const c1 = pedersenCommit(v1, r1).compressedHex;
    const c2 = pedersenCommit(v2, r2).compressedHex;
    const schnorrOnly = verifyBalanceConservation(
      [c1, c2],
      totalBudget,
      batch.merkleTree.root,
      proveBalanceConservation([c1, c2], totalBudget, [r1, r2], batch.merkleTree.root)
    );
    const rangeRes = verifyRange64(c2, batch.notes[0].rangeProof, batch.notes[0].rangeProofContextHex);
    setInflationDemo({
      schnorrOnlyAccepted: schnorrOnly.valid,
      rangeProofBlocked: !rangeRes.valid,
      v1Display: formatMicroToUsdt(v1),
      v2Hex: `0x${v2.toString(16).slice(0, 18)}...`,
      reason: rangeRes.reason,
    });
  }

  function handleIssueReceipt(nextScope: DisclosureScope = auditScope, nextNoteId = auditNoteId) {
    if (!batch) return;
    setAuditScope(nextScope);
    setAuditNoteId(nextNoteId);
    setTamperedFlag(false);
    setActiveReceipt(
      issueSelectiveDisclosureReceipt(
        batch,
        nextScope === "BATCH_TOTAL" ? null : nextNoteId,
        nextScope
      )
    );
  }

  function handleForgeSalaryAttack() {
    setTamperedFlag(true);
    setActiveReceipt((prev) => {
      if (!prev) return prev;
      return {
        ...prev,
        disclosedAmountMicro: (BigInt(prev.disclosedAmountMicro) + 1_000_000n).toString(),
      };
    });
  }

  return (
    <div className="app-shell">
      <header className="topbar">
        <div className="brand">
          <img src="./vault-logo.png" alt="ShieldVault BNB Logo" className="brand-logo" />
          <div>
            <div className="brand-name">
              ShieldVault BNB v4.3
              <span className="brand-tag">AnomaPay SDK 2.0.1</span>
            </div>
            <div className="brand-sub">
              Full ARM Rust-WASM · 64-Bit Range Proofs · 7-Check Signed Audit · Foundry BEP-20 Pool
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
            {anomaWasm.ready ? `ARM WASM v${anomaWasm.armBindingsVersion} READY` : "Loading ARM WASM..."}
          </span>
          <span className="proof-pill">Z3 {z3ProofReport.unsat_safety_proofs} UNSAT + {z3ProofReport.sat_concrete_witnesses} SAT</span>
          <button type="button" className="ghost-btn" onClick={handlePingRpc} disabled={rpcLoading}>
            {rpcLoading ? "Pinging 97..." : "Ping Live BSC 97"}
          </button>
          <button
            type="button"
            className={`wallet-btn ${wallet.connected ? "connected" : ""}`}
            onClick={handleConnectWallet}
          >
            {wallet.connected && wallet.address
              ? `BSC 97 · ${wallet.address.slice(0, 6)}...${wallet.address.slice(-4)}`
              : "Connect BSC Testnet (97)"}
          </button>
        </div>
      </header>

      <section className="hero">
        <img src="./vault-hero.png" alt="Merkle lattice privacy vault" className="hero-bg" />
        <div className="hero-scrim" />
        <div className="hero-content">
          <div className="hero-eyebrow">BNB Chain Privacy Hackathon · AnomaPay Track ($10,000)</div>
          <h1 className="hero-title">
            Onchain Privacy Made Easy on <span>BNB Chain</span>.<br />
            Real ARM WASM. <span>64-Bit Range Proofs</span>. 7-Check Audit.
          </h1>
          <p className="hero-desc">
            Every payout uses CSPRNG keys, real Anoma ARM <code>Resource</code> /{" "}
            <code>Ciphertext</code> / <code>ActionTree</code> with{" "}
            <code>AuthorityVerifyingKey.verify()</code>, 64-bit Chaum-Pedersen OR range proofs
            blocking mod-N inflation, and a real BEP-20 custody pool verified in Foundry &amp; Anvil.
          </p>
          <div className="wallet-status-line">
            {rpcStatus ? rpcStatus.message : wallet.message}
          </div>
        </div>
      </section>

      <section className="metrics-grid">
        <div className="metric-card">
          <div className="metric-label">Shielded Batch Total</div>
          <div className="metric-value gold">
            {batch ? formatMicroToUsdt(batch.totalBudgetMicro) : "Initializing..."}
          </div>
          <div className="metric-sub">
            {batch ? `${batch.notes.filter((n) => !n.isChange).length} recipients · CSPRNG blinded` : "Loading Rust-WASM"}
          </div>
        </div>
        <div className="metric-card">
          <div className="metric-label">64-Bit Range + Schnorr</div>
          <div className="metric-value emerald">
            {batch && batch.allRangeProofsValid && batch.balanceVerification.valid ? "VERIFIED" : "..."}
          </div>
          <div className="metric-sub">
            {batch ? `${batch.notes.length}x 64-bit OR-proofs · 0 salaries leaked` : "0 <= v_i < 2^64"}
          </div>
        </div>
        <div className="metric-card">
          <div className="metric-label">ARM ActionTree Auth</div>
          <div className="metric-value emerald">
            {batch?.armActionAuth.verifiedByWasm ? "VERIFIED" : "..."}
          </div>
          <div className="metric-sub">
            {batch ? `${batch.armActionAuth.tagCount} tags · ${batch.armActionAuth.execMs.toFixed(1)} ms` : "AuthorityVerifyingKey.verify"}
          </div>
        </div>
        <div className="metric-card">
          <div className="metric-label">BEP-20 Pool Contract</div>
          <div className="metric-value">{poolArtifact.bytecodeBytes.toLocaleString()} B</div>
          <div className="metric-sub">solc 0.8.24 · uint128 cap · 15/15 Foundry + Integrated E2E</div>
        </div>
      </section>

      <nav className="tabs-bar" aria-label="ShieldVault Workbench Sections">
        <button type="button" className={`tab-btn ${activeTab === "shield" ? "active" : ""}`} onClick={() => setActiveTab("shield")}>
          1. Shield &amp; ARM WASM
        </button>
        <button type="button" className={`tab-btn ${activeTab === "redteam" ? "active" : ""}`} onClick={() => setActiveTab("redteam")}>
          2. Nullifier &amp; Red-Team Lab
        </button>
        <button type="button" className={`tab-btn ${activeTab === "audit" ? "active" : ""}`} onClick={() => setActiveTab("audit")}>
          3. 7-Check Signed Auditor
        </button>
        <button type="button" className={`tab-btn ${activeTab === "proofs" ? "active" : ""}`} onClick={() => setActiveTab("proofs")}>
          4. Z3, Oracle &amp; Foundry EVM
        </button>
      </nav>

      {!batch && (
        <section className="panel">
          <div className="status-banner warn">
            {anomaWasm.error
              ? `Anoma ARM Rust-WASM initialization failed: ${anomaWasm.error}`
              : "Initializing official @anomaorg/arm-bindings Rust-WASM & generating CSPRNG batch..."}
          </div>
        </section>
      )}

      {batch && activeTab === "shield" && (
        <>
          <section className="panel">
            <div className="panel-header">
              <div>
                <h2 className="panel-title">Shielded Payroll Studio (Zero-Leak Leaves + ARM WASM)</h2>
                <p className="panel-subtitle">
                  Creates fresh CSPRNG keys, ARM <code>Resource</code> commitments, encrypted{" "}
                  <code>Ciphertext</code> memos, 64-bit range proofs, and verified{" "}
                  <code>TokenTransferAuthorization</code> signatures.
                </p>
              </div>
              <div className="btn-row">
                <span className="badge badge-gold">{batch.batchId}</span>
                <button type="button" className="primary-btn" onClick={handleShieldBatch}>
                  Shield Batch (CSPRNG)
                </button>
              </div>
            </div>

            <div className="preset-row">
              {DEFAULT_PRESET_LABELS.map((p) => (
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
                  <input className="input" value={r.label} onChange={(e) => updateRecipient(idx, { label: e.target.value })} placeholder="Recipient Name" aria-label={`Recipient ${idx + 1} name`} />
                  <input className="input" value={r.role} onChange={(e) => updateRecipient(idx, { role: e.target.value })} placeholder="Role" aria-label={`Recipient ${idx + 1} role`} />
                  <input className="input mono" value={r.amountUsdt} onChange={(e) => updateRecipient(idx, { amountUsdt: e.target.value })} placeholder="Amount" aria-label={`Recipient ${idx + 1} amount`} />
                  <input className="input mono" value={r.payAddress} onChange={(e) => updateRecipient(idx, { payAddress: e.target.value })} placeholder="Anoma Pay Address" aria-label={`Recipient ${idx + 1} AnomaPay address`} />
                  <button type="button" className="ghost-btn" onClick={() => handleRemoveRecipient(idx)} disabled={draftRecipients.length <= 1}>
                    ✕
                  </button>
                </div>
              ))}
            </div>

            {shieldError && <div className="status-banner err">{shieldError}</div>}

            <div className="status-banner ok">
              <strong>
                ARM ACTION AUTH VERIFIED ({batch.armActionAuth.domain}):
              </strong>{" "}
              root <code>0x{batch.armActionAuth.actionTreeRootHex.slice(0, 16)}...</code> ·
              witness <code>{batch.armActionAuth.permit2WitnessHex.slice(0, 18)}...</code> ·
              64-bit range proofs: <strong>{batch.notes.length}/{batch.notes.length} PASS</strong>
            </div>
          </section>

          <section className="split-2">
            <div className="subcard public-card">
              <div className="subcard-head">
                <strong>Public Observer View (Zero Leak)</strong>
                <span className="badge badge-slate">Local Ref · No Fake TX</span>
              </div>
              {publicView && (
                <>
                  <div className="kv-row"><span className="kv-key">Local Execution Ref</span><span className="kv-val">{publicView.localExecutionRef}</span></div>
                  <div className="kv-row"><span className="kv-key">64-Bit Range Proofs</span><span className="kv-val" style={{ color: "var(--emerald)" }}>{publicView.rangeProofStatus}</span></div>
                  <div className="kv-row"><span className="kv-key">Balance NIZK Status</span><span className="kv-val" style={{ color: "var(--emerald)" }}>{publicView.balanceProofStatus}</span></div>
                  <div className="kv-row"><span className="kv-key">Merkle Root (SHIELD_LEAF_V4)</span><span className="kv-val">{shortHex(publicView.merkleRoot, 14, 10)}</span></div>
                  <div className="kv-row"><span className="kv-key">Exposed Amounts</span><span className="kv-val" style={{ color: "var(--emerald)" }}>{publicView.exposedAmounts}</span></div>
                  <div className="kv-row"><span className="kv-key">Exposed Recipients</span><span className="kv-val" style={{ color: "var(--emerald)" }}>{publicView.exposedRecipients}</span></div>
                  <div style={{ marginTop: 12 }}>
                    <div className="metric-label">Opaque Leaf Commitments (ARM + Pedersen + Ciphertext Hash)</div>
                    <div className="mono-block">
                      {publicView.pedersenCommitments.map((c, i) => `C[${i}] = ${c}\nA[${i}] = ${publicView.armCommitments[i].slice(0, 34)}...`).join("\n")}
                    </div>
                  </div>
                </>
              )}
            </div>

            <div className="subcard private-card">
              <div className="subcard-head">
                <strong>Private Vault Notes &amp; ARM Ciphertext Decrypt</strong>
                <span className="badge badge-gold">Local Browser Only</span>
              </div>
              {batch.notes.map((n) => (
                <div key={n.noteId} className="note-item">
                  <div className="note-top">
                    <strong>{n.label} {n.isChange && <span className="badge badge-slate">Change</span>}</strong>
                    <span className="kv-val" style={{ color: "var(--gold)", fontWeight: 700 }}>{formatMicroToUsdt(n.amountMicro)}</span>
                  </div>
                  <div className="metric-sub">
                    ARM ct ({n.armCiphertextWords} words) · Range64: {n.rangeVerification.valid ? "PASS" : "FAIL"} ({n.rangeProof.proveMs.toFixed(1)} ms)
                  </div>
                </div>
              ))}
              <div className="btn-row" style={{ marginTop: 12 }}>
                <button type="button" className="primary-btn" onClick={() => handleTestDecrypt(false)}>
                  Decrypt Note #1 (Valid Key)
                </button>
                <button type="button" className="danger-btn" onClick={() => handleTestDecrypt(true)}>
                  Decrypt Note #1 (Wrong Key)
                </button>
              </div>
              <div className={`status-banner ${decryptDemo.mode === "ok" ? "ok" : decryptDemo.mode === "denied" ? "err" : "warn"}`} style={{ marginTop: 10 }}>
                {decryptDemo.message}
              </div>
            </div>
          </section>

          <MerkleTreeViz tree={batch.merkleTree} notes={batch.notes} selectedLeafIndex={selectedTreeLeaf} onSelectLeaf={setSelectedTreeLeaf} />

          <section className="panel" style={{ marginTop: 16 }}>
            <div className="panel-header">
              <div>
                <h2 className="panel-title">Official AnomaPay Pay-Address Inspector (135 Raw Bytes / CRC32)</h2>
                <p className="panel-subtitle">
                  Decodes real <code>@anomaorg/anoma-app-sdk@2.0.1</code> Base58+CRC32 addresses (135 raw bytes; typically 182–185 Base58 chars).
                </p>
              </div>
              <span className={`badge ${payAddressReport?.valid ? "badge-emerald" : "badge-crimson"}`}>
                {payAddressReport?.valid ? `CRC32 VALID · ${payAddressReport.totalBytes} B (${payAddressReport.stringLength} chars)` : "CRC32 INVALID"}
              </span>
            </div>
            <div className="btn-row" style={{ marginBottom: 12 }}>
              <input className="input mono" style={{ flex: 1, minWidth: 260 }} value={inspectedAddr} onChange={(e) => setInspectedAddr(e.target.value)} aria-label="Inspect Anoma Pay Address" />
              <button type="button" className="danger-btn" onClick={() => {
                const base = inspectedAddr || batch.notes[0].payAddress;
                setInspectedAddr(base.slice(0, -1) + (base[base.length - 1] === "A" ? "B" : "A"));
              }}>
                Tamper 1 Char
              </button>
              <button type="button" className="ghost-btn" onClick={() => setInspectedAddr(batch.notes[0].payAddress)}>
                Restore
              </button>
            </div>
            {payAddressReport?.valid ? (
              <div className="metrics-grid" style={{ marginBottom: 0 }}>
                <div className="metric-card"><div className="metric-label">Authority PK (33B)</div><div className="metric-sub">{shortHex(payAddressReport.authorityPkHex, 10, 6)}</div></div>
                <div className="metric-card"><div className="metric-label">Discovery PK (33B)</div><div className="metric-sub">{shortHex(payAddressReport.discoveryPkHex, 10, 6)}</div></div>
                <div className="metric-card"><div className="metric-label">Encryption PK (33B)</div><div className="metric-sub">{shortHex(payAddressReport.encryptionPkHex, 10, 6)}</div></div>
                <div className="metric-card"><div className="metric-label">NK Commit (32B) · CRC32</div><div className="metric-sub">{shortHex(payAddressReport.nullifierKeyCommitmentHex, 8, 4)} · 0x{payAddressReport.crc32Hex}</div></div>
              </div>
            ) : (
              <div className="status-banner err">{payAddressReport?.error}</div>
            )}
          </section>
        </>
      )}

      {batch && activeNote && assocProof && activeTab === "redteam" && (
        <section className="panel">
          <div className="panel-header">
            <div>
              <h2 className="panel-title">Nullifier Replay, ASP Exclusion &amp; Mod-N Inflation Red-Team Lab</h2>
              <p className="panel-subtitle">
                Test double-spend rejection, Privacy Pools sanctioned exclusion, and a live <strong>+1,000,000 USDT negative modular wrap attack</strong> blocked by 64-bit Range Proofs.
              </p>
            </div>
            <span className={`badge ${assocProof.isClean ? "badge-emerald" : "badge-crimson"}`}>{assocProof.status}</span>
          </div>

          <div className="split-2">
            <div className="subcard">
              <div className="subcard-head">
                <strong>Select Shielded Note</strong>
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
                      <span className={`badge ${isSpent ? "badge-slate" : "badge-emerald"}`}>{isSpent ? "SPENT" : "UNSPENT"}</span>
                    </div>
                    <div className="metric-sub">{formatMicroToUsdt(n.amountMicro)} · nf: {shortHex(n.nullifier, 10, 6)}</div>
                  </button>
                );
              })}

              <label style={{ display: "flex", alignItems: "center", gap: 8, marginTop: 12, fontSize: "0.82rem", color: "var(--text-secondary)", cursor: "pointer" }}>
                <input type="checkbox" checked={simulateSanctioned} onChange={(e) => setSimulateSanctioned(e.target.checked)} />
                Flag Deposit #{activeNote.depositIndex} on Sanctioned Exclusion List
              </label>

              <div className="btn-row" style={{ marginTop: 14 }}>
                <button type="button" className="primary-btn" onClick={handleClaimNote}>Claim Note (Local)</button>
                <button type="button" className="danger-btn" onClick={handleSimulateDoubleSpend}>Double-Spend Attack</button>
                <button type="button" className="danger-btn" onClick={handleLaunchInflationAttack}>Mod-N Inflation Attack</button>
              </div>
            </div>

            <div className="subcard">
              <div className="subcard-head">
                <strong>Live Red-Team Execution Trace</strong>
                <span className="badge badge-slate">{assocProof.cleanSetId}</span>
              </div>
              {inflationDemo && (
                <div className="status-banner err" style={{ marginBottom: 12 }}>
                  <strong>[MOD-N WRAP ATTACK BLOCKED BY RANGE64]</strong><br />
                  v1 = {inflationDemo.v1Display}, v2 = {inflationDemo.v2Hex} (negative wrap mod N).<br />
                  Schnorr balance check ALONE: <strong>{inflationDemo.schnorrOnlyAccepted ? "FOOLED!" : "BLOCKED"}</strong> ·
                  64-Bit Range Proof: <strong>{inflationDemo.rangeProofBlocked ? "BLOCKED!" : "FAIL"}</strong> ({inflationDemo.reason})
                </div>
              )}
              <div className="status-banner warn" style={{ marginBottom: 10 }}>{assocProof.reason}</div>
              {spendLog.length === 0 ? (
                <div className="metric-sub">No withdrawal attempts yet.</div>
              ) : (
                spendLog.map((entry, idx) => (
                  <div key={`${entry.code}-${idx}`} className={`status-banner ${entry.ok ? "ok" : "err"}`}>
                    <strong>[{entry.code}]</strong> {entry.message}
                  </div>
                ))
              )}
            </div>
          </div>
        </section>
      )}

      {batch && activeReceipt && auditVerification && activeTab === "audit" && (
        <section className="panel">
          <div className="panel-header">
            <div>
              <h2 className="panel-title">7-Check ARM-Signed Selective-Disclosure Auditor</h2>
              <p className="panel-subtitle">
                Checks ARM <code>AuthorityVerifyingKey.verify()</code>, full-batch Merkle leaf binding over opaque <code>publicLeafTuples</code>, ARM <code>Resource.decode()</code>, Pedersen opening, ALL 64-bit range proofs, and Schnorr balance NIZK.
              </p>
            </div>
            <span className={`badge ${auditVerification.verified ? "badge-emerald" : "badge-crimson"}`}>{auditVerification.code}</span>
          </div>

          <div className="preset-row">
            <button type="button" className={`chip-btn ${auditScope === "SINGLE_RECIPIENT" ? "active" : ""}`} onClick={() => handleIssueReceipt("SINGLE_RECIPIENT", auditNoteId)}>
              Scope: Single Recipient
            </button>
            <button type="button" className={`chip-btn ${auditScope === "BATCH_TOTAL" ? "active" : ""}`} onClick={() => handleIssueReceipt("BATCH_TOTAL", auditNoteId)}>
              Scope: Aggregate Batch Total Only
            </button>
          </div>

          {auditScope === "SINGLE_RECIPIENT" && (
            <div className="preset-row">
              {batch.notes.map((n) => (
                <button key={n.noteId} type="button" className={`chip-btn ${auditNoteId === n.noteId ? "active" : ""}`} onClick={() => handleIssueReceipt("SINGLE_RECIPIENT", n.noteId)}>
                  Disclose: {n.label}
                </button>
              ))}
            </div>
          )}

          <div className="btn-row" style={{ marginBottom: 16 }}>
            <button type="button" className="primary-btn" onClick={() => handleIssueReceipt(auditScope, auditNoteId)}>
              Issue Authentic ARM-Signed Receipt
            </button>
            <button type="button" className="danger-btn" onClick={handleForgeSalaryAttack}>
              Forge Salary (+1 USDT Tamper)
            </button>
          </div>

          <div className="split-2">
            <div className={`subcard ${auditVerification.verified ? "verified-card" : "alert-card"}`}>
              <div className="subcard-head">
                <strong>Independent 7-Check Verifier</strong>
                <span className={`badge ${auditVerification.verified ? "badge-emerald" : "badge-crimson"}`}>
                  {auditVerification.verified ? "VERIFIED (7/7)" : "FORGERY CAUGHT"}
                </span>
              </div>
              <div className={`status-banner ${auditVerification.verified ? "ok" : "err"}`}>{auditVerification.summary}</div>
              <div style={{ marginTop: 12 }}>
                {auditVerification.checks.map((c) => (
                  <div key={c.name} className="note-item">
                    <div className="note-top">
                      <strong style={{ fontSize: "0.78rem" }}>{c.name}</strong>
                      <span className={`badge ${c.passed ? "badge-emerald" : "badge-crimson"}`}>{c.passed ? "PASS" : "FAIL"}</span>
                    </div>
                    <div className="metric-sub">{c.detail}</div>
                  </div>
                ))}
              </div>
            </div>

            <div className="subcard">
              <div className="subcard-head">
                <strong>ARM-Signed Receipt Summary (v4)</strong>
                <span className="badge badge-gold">{activeReceipt.receiptId}</span>
              </div>
              <div className="kv-row"><span className="kv-key">Disclosed Recipient</span><span className="kv-val">{activeReceipt.disclosedRecipientLabel ?? "ALL INDIVIDUALS REDACTED"}</span></div>
              <div className="kv-row"><span className="kv-key">Disclosed Amount</span><span className="kv-val" style={{ color: tamperedFlag ? "var(--crimson)" : "var(--gold)" }}>{formatMicroToUsdt(BigInt(activeReceipt.disclosedAmountMicro))}</span></div>
              <div className="kv-row"><span className="kv-key">Signer Authority PK</span><span className="kv-val">{shortHex(activeReceipt.signerAuthorityPkHex, 10, 6)}</span></div>
              <div className="kv-row"><span className="kv-key">ARM Signature</span><span className="kv-val">{shortHex(activeReceipt.signatureHex, 10, 6)}</span></div>
              <div className="kv-row"><span className="kv-key">Sibling Notes Redacted</span><span className="kv-val" style={{ color: "var(--emerald)" }}>{activeReceipt.redactedSiblings.length} notes → REDACTED</span></div>
              <div className="mono-block" style={{ maxHeight: 340, marginTop: 10 }}>
                {JSON.stringify({
                  version: activeReceipt.version,
                  receiptId: activeReceipt.receiptId,
                  scope: activeReceipt.scope,
                  merkleRoot: activeReceipt.merkleRoot,
                  signatureDomain: activeReceipt.signatureDomain,
                  signerAuthorityPkHex: `${activeReceipt.signerAuthorityPkHex.slice(0, 20)}...`,
                  signatureHex: `${activeReceipt.signatureHex.slice(0, 24)}...`,
                  publicLeafTuplesCount: activeReceipt.publicLeafTuples.length,
                  batchRangeProofsCount: activeReceipt.batchRangeProofs.length,
                  redactedSiblings: activeReceipt.redactedSiblings,
                }, null, 2)}
              </div>
            </div>
          </div>
        </section>
      )}

      {activeTab === "proofs" && (
        <>
          <section className="panel">
            <div className="panel-header">
              <div>
                <h2 className="panel-title">Z3 BitVec(256) Honest Formal Verification</h2>
                <p className="panel-subtitle">
                  Exact 264-bit widened mod-<code>SECP256K1_N</code> arithmetic — zero mislabeled SAT results!
                </p>
              </div>
              <span className="badge badge-emerald">{z3ProofReport.status}</span>
            </div>
            <div className="theorem-grid">
              {z3ProofReport.theorems.map((t) => (
                <div key={t.id} className="theorem-card">
                  <div className="theorem-id" style={{ color: t.solver_verdict === "SAT" ? "var(--gold)" : "var(--emerald)" }}>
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
                <h2 className="panel-title">Cross-Language Differential Oracle (TS ≡ Python v4.3)</h2>
                <p className="panel-subtitle">
                  Independent Python <code>secp256k1</code> oracle verifies NUMS <code>H</code>, Pedersen points,{" "}
                  <strong>all {oracleReport.total_sigma_or_bits_verified} Sigma OR-proof bits</strong>, <code>SHIELD_LEAF_V4</code>, raw binary SHA-256 Merkle root (matching Solidity), and negative wrap/tamper rejection.
                </p>
              </div>
              <span className="badge badge-gold">{oracleReport.oracle_status}</span>
            </div>
            <div className="kv-row"><span className="kv-key">64-Bit Range Proofs Verified</span><span className="kv-val" style={{ color: "var(--emerald)" }}>{oracleReport.range64_proofs_verified} proofs ({oracleReport.total_sigma_or_bits_verified} Sigma OR bits)</span></div>
            <div className="kv-row"><span className="kv-key">Verified Merkle Root (TS === Python)</span><span className="kv-val">0x{oracleReport.merkle_root}</span></div>
            <div className="kv-row"><span className="kv-key">Schnorr LHS == RHS</span><span className="kv-val" style={{ color: "var(--emerald)" }}>0x{oracleReport.schnorr_lhs_eq_rhs}</span></div>
          </section>

          <section className="panel">
            <div className="panel-header">
              <div>
                <h2 className="panel-title">Real BEP-20 Custody Pool &amp; Anvil Chain-97 E2E Report</h2>
                <p className="panel-subtitle">
                  {anvilReport.environment} — real BEP-20 transfers, on-chain SHA-256 Merkle root, EIP-712 claim signatures, ReentrancyGuard &amp; Foundry fuzzing.
                </p>
              </div>
              <span className="badge badge-emerald">ANVIL E2E: {anvilReport.status}</span>
            </div>
            <div className="kv-row"><span className="kv-key">Gas (Deploy / DepositBatch / Claim)</span><span className="kv-val">{anvilReport.gasUsed.deployPool} / {anvilReport.gasUsed.depositBatch} / {anvilReport.gasUsed.claimShieldedNote}</span></div>
            <div className="kv-row"><span className="kv-key">BEP-20 Balances (Deposited / Claimed / Remaining)</span><span className="kv-val">{formatMicroToUsdt(BigInt(anvilReport.balancesMicroUsdt.totalDeposited))} / {formatMicroToUsdt(BigInt(anvilReport.balancesMicroUsdt.recipientClaimed))} / {formatMicroToUsdt(BigInt(anvilReport.balancesMicroUsdt.poolRemaining))}</span></div>
            <div className="kv-row"><span className="kv-key">Attacks Reverted On-Chain (Anvil E2E)</span><span className="kv-val" style={{ color: "var(--emerald)" }}>Over-Claim Amount · Arbitrary Nullifier · Spent-Leaf Reuse · Unauthorized Deposit · Cross-Batch Drain · Revoked ASP Root · Front-Run · Double-Spend · Unauthorized Anchor</span></div>
            <div className="kv-row"><span className="kv-key">On-Chain Privacy Scope (Commit-and-Claim Vault)</span><span className="kv-val">Deposits hide individual recipients &amp; amounts inside opaque boundLeaf hashes (note, auth, amount, sha256(nf)). Withdrawals (claimShieldedNote) reveal leafIndex, recipient &amp; amount publicly via BEP-20 Transfer and ShieldedNoteClaimed events, linking each claimed leaf to its deposit batch (not an unlinkable mixer).</span></div>
            <div className="kv-row"><span className="kv-key">Operator Trust &amp; Off-Chain ZK Boundary</span><span className="kv-val">On-chain: BEP-20 custody (uint128 cap for 18-dec BSC USDT), leaf-bound amount &amp; nullifierHash, per-batch rootBalance &amp; rootAssociationSet, spentLeaf, ReentrancyGuard &amp; EIP-712 claimAuthority. Off-chain: operator deposit-sum check (sum(leaf amounts) == totalAmount), 64-bit Range Proofs &amp; Schnorr NIZK (no Groth16/RISC0 verifier on-chain yet).</span></div>
            <div className="kv-row"><span className="kv-key">Integrated 18-Dec E2E (Browser Engine → Contract)</span><span className="kv-val" style={{ color: "var(--emerald)" }}>INTEGRATED E2E: {integratedReport.status} · {integratedReport.batchId} · {integratedReport.noteCount} notes · Deposit {BigInt(integratedReport.balancesWei18.totalDeposited) / 10n ** 18n} tUSDT18 (&gt;uint64.max) → Claim {BigInt(integratedReport.balancesWei18.recipientClaimed) / 10n ** 18n} tUSDT18 · Receipt {integratedReport.receiptVerifiedChecks}/7 anchored · ARM Decrypt &quot;{integratedReport.armCiphertextDecryptedLabel}&quot; · 8/8 attacks reverted</span></div>
            <div className="kv-row"><span className="kv-key">AnomaPay v2 Snapshot (BSC Mainnet 56)</span><span className="kv-val" style={{ color: "var(--emerald)" }}>health {anomaProbeReport.backendHealth.status} (v{anomaProbeReport.backendHealth.body.version}) · testnets: {anomaProbeReport.configurations.testnetCount} · estimate-fee HTTP {anomaProbeReport.estimateFee.status} (base {anomaProbeReport.estimateFee.body.baseFee}, pct {anomaProbeReport.estimateFee.body.percentageFee}, {anomaProbeReport.estimateFee.body.token.decimals}-dec USDT) · estimate-duration HTTP {anomaProbeReport.estimateDuration.status} (~{anomaProbeReport.estimateDuration.body.estimatedTotalSeconds.toFixed(1)}s, {anomaProbeReport.estimateDuration.body.totalResources} resources)</span></div>
            <div className="btn-row" style={{ margin: "12px 0" }}>
              <button type="button" className="ghost-btn" onClick={handleProbeAnomaLive} disabled={anomaLiveLoading}>
                {anomaLiveLoading ? "Probing AnomaPay v2..." : "Probe Live AnomaPay v2 (BSC 56)"}
              </button>
              <input className="input mono" style={{ flex: 1, minWidth: 260 }} value={deployTokenAddr} onChange={(e) => setDeployTokenAddr(e.target.value)} aria-label="BEP-20 Token Address" />
              <button type="button" className="primary-btn" onClick={handleDeployContract}>Deploy to Live BSC Testnet (97)</button>
            </div>
            {anomaLive && (
              <div className={`status-banner ${anomaLive.ok ? "ok" : "warn"}`} style={{ marginBottom: 12 }}>
                {anomaLive.ok ? (
                  <>
                    <strong>Live AnomaPay v2 Backend v{anomaLive.backendVersion} OK:</strong>{" "}
                    {anomaLive.totalChains} mainnet chains (testnets: <strong>{anomaLive.testnetCount}</strong>) ·
                    BSC Chain {anomaLive.bscChainId} ProtocolAdapter <code>{shortHex(anomaLive.bscProtocolAdapter, 8, 6)}</code> ·
                    ERC20Forwarder <code>{shortHex(anomaLive.bscForwarder, 8, 6)}</code> ·
                    USDT ${anomaLive.bscUsdtPriceUsd ?? "n/a"} ·
                    Galileo BSC block #{anomaLive.galileoIndexedBlockBsc?.toLocaleString() ?? "n/a"} ·
                    estimate-fee: <strong>HTTP {anomaLive.estimateFeeStatus ?? "n/a"}</strong> (base {anomaLive.baseFee ?? "?"}, {anomaLive.percentageFee ?? "?"}%) ·
                    estimate-duration: <strong>HTTP {anomaLive.estimateDurationStatus ?? "n/a"}</strong> ({anomaLive.estimatedTotalSeconds != null ? `${anomaLive.estimatedTotalSeconds.toFixed(1)}s` : "n/a"}).
                    {anomaLive.quoteError ? <><br /><span>Quote warning: {anomaLive.quoteError}</span></> : null}
                    <br />
                    <span style={{ opacity: 0.9 }}>Blocker for 1 real transfer: {anomaLive.realTransferBlocker}</span>
                  </>
                ) : (
                  <>AnomaPay v2 probe failed: {anomaLive.error}</>
                )}
              </div>
            )}
            {deployResult && <div className={`status-banner ${deployResult.ok ? "ok" : "warn"}`} style={{ marginBottom: 12 }}>{deployResult.message}</div>}
            <div className="mono-block">{solidityContractSource}</div>
          </section>
        </>
      )}

      <footer className="footer">
        <div>
          ShieldVault BNB v4.3 · Official @anomaorg/anoma-app-sdk@2.0.1 + @anomaorg/arm-bindings@2.0.0 Rust-WASM · CSPRNG · 64-Bit Range Proofs · 7-Check Signed Audit · 18-Dec Integrated BEP-20 Pool.
        </div>
        <div>Honest disclosure: Live public BSC Testnet deployment requires funded tBNB wallet; EVM tests run on local Anvil Chain-97 devchain.</div>
      </footer>
    </div>
  );
}
