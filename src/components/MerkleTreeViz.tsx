import { useMemo } from "react";
import { getMerkleProof, verifyMerkleProof, type MerkleTree, type ShieldedNote } from "../core/shieldEngine";
import { shortHex } from "../core/sha256";

interface MerkleTreeVizProps {
  tree: MerkleTree;
  notes: ShieldedNote[];
  selectedLeafIndex: number;
  onSelectLeaf: (idx: number) => void;
}

export function MerkleTreeViz({ tree, notes, selectedLeafIndex, onSelectLeaf }: MerkleTreeVizProps) {
  const safeIdx = Math.max(0, Math.min(selectedLeafIndex, Math.max(0, tree.leaves.length - 1)));

  const proofInfo = useMemo(() => {
    if (tree.leaves.length === 0) return { proof: [], verified: false, pathSet: new Set<string>(), siblingSet: new Set<string>() };
    const proof = getMerkleProof(tree, safeIdx);
    const verified = verifyMerkleProof(tree.leaves[safeIdx], proof, tree.root);
    const pathSet = new Set<string>();
    const siblingSet = new Set<string>();

    let idx = safeIdx;
    for (let lvl = 0; lvl < tree.levels.length; lvl++) {
      pathSet.add(`${lvl}:${idx}`);
      if (lvl < tree.levels.length - 1) {
        const row = tree.levels[lvl];
        const isRight = idx % 2 === 1;
        const sibIdx = isRight ? idx - 1 : idx + 1;
        siblingSet.add(`${lvl}:${sibIdx < row.length ? sibIdx : idx}`);
      }
      idx = Math.floor(idx / 2);
    }
    return { proof, verified, pathSet, siblingSet };
  }, [tree, safeIdx]);

  const width = 980;
  const rowHeight = 82;
  const topPad = 42;
  const levelCount = tree.levels.length;
  const height = topPad + levelCount * rowHeight + 48;

  // Compute node positions top-down (root at top, leaves at bottom)
  const positions = useMemo(() => {
    const map = new Map<string, { x: number; y: number }>();
    for (let lvl = 0; lvl < levelCount; lvl++) {
      const row = tree.levels[lvl];
      const visualRow = levelCount - 1 - lvl; // root = 0, leaves = levelCount - 1
      const y = topPad + visualRow * rowHeight;
      const step = width / (row.length + 1);
      for (let idx = 0; idx < row.length; idx++) {
        map.set(`${lvl}:${idx}`, { x: step * (idx + 1), y });
      }
    }
    return map;
  }, [tree, levelCount]);

  const activeNote = notes[safeIdx];

  return (
    <div className="subcard" style={{ marginTop: 16 }}>
      <div className="subcard-head">
        <div>
          <strong>Interactive Binary Merkle Inclusion Proof Tree</strong>
          <div className="metric-sub" style={{ marginTop: 2 }}>
            Click any shielded leaf below to trace its exact inclusion path (Gold) and sibling hashes (Emerald).
          </div>
        </div>
        <span className={`badge ${proofInfo.verified ? "badge-emerald" : "badge-crimson"}`}>
          {proofInfo.verified
            ? `PROOF VERIFIED (${proofInfo.proof.length} STEPS)`
            : "PROOF INVALID"}
        </span>
      </div>

      <div style={{ overflowX: "auto" }}>
        <svg
          viewBox={`0 0 ${width} ${height}`}
          style={{ width: "100%", maxWidth: "100%", height: "auto", display: "block" }}
          role="img"
          aria-label="Interactive Binary Merkle Tree showing shielded note inclusion path"
        >
          {/* Edges */}
          {tree.levels.slice(0, -1).map((row, lvl) =>
            row.map((_, idx) => {
              const parentIdx = Math.floor(idx / 2);
              const from = positions.get(`${lvl}:${idx}`);
              const to = positions.get(`${lvl + 1}:${parentIdx}`);
              if (!from || !to) return null;
              const isOnPath =
                proofInfo.pathSet.has(`${lvl}:${idx}`) &&
                proofInfo.pathSet.has(`${lvl + 1}:${parentIdx}`);
              const isSib =
                proofInfo.siblingSet.has(`${lvl}:${idx}`) &&
                proofInfo.pathSet.has(`${lvl + 1}:${parentIdx}`);
              return (
                <line
                  key={`e-${lvl}-${idx}`}
                  x1={from.x}
                  y1={from.y}
                  x2={to.x}
                  y2={to.y}
                  stroke={
                    isOnPath
                      ? "#F0B90B"
                      : isSib
                        ? "#10B981"
                        : "rgba(148,163,184,0.22)"
                  }
                  strokeWidth={isOnPath ? 3 : isSib ? 2 : 1.2}
                  strokeDasharray={isSib ? "5 4" : undefined}
                />
              );
            })
          )}

          {/* Nodes */}
          {tree.levels.map((row, lvl) =>
            row.map((hash, idx) => {
              const pos = positions.get(`${lvl}:${idx}`);
              if (!pos) return null;
              const isLeaf = lvl === 0;
              const isRoot = lvl === levelCount - 1;
              const isOnPath = proofInfo.pathSet.has(`${lvl}:${idx}`);
              const isSib = proofInfo.siblingSet.has(`${lvl}:${idx}`);
              const boxW = isRoot ? 210 : isLeaf ? 142 : 132;
              const boxH = isLeaf ? 48 : 34;
              const fill = isOnPath
                ? "#1b1708"
                : isSib
                  ? "#071c15"
                  : "#0e121a";
              const stroke = isOnPath
                ? "#F0B90B"
                : isSib
                  ? "#10B981"
                  : "rgba(255,255,255,0.16)";
              const textColor = isOnPath
                ? "#FCD535"
                : isSib
                  ? "#6EE7B7"
                  : "#CBD5E1";

              return (
                <g
                  key={`n-${lvl}-${idx}`}
                  style={{ cursor: isLeaf ? "pointer" : "default" }}
                  onClick={isLeaf ? () => onSelectLeaf(idx) : undefined}
                >
                  <rect
                    x={pos.x - boxW / 2}
                    y={pos.y - boxH / 2}
                    width={boxW}
                    height={boxH}
                    rx={8}
                    fill={fill}
                    stroke={stroke}
                    strokeWidth={isOnPath ? 2 : 1.2}
                  />
                  <text
                    x={pos.x}
                    y={pos.y - (isLeaf ? 6 : -4)}
                    textAnchor="middle"
                    fill={textColor}
                    fontSize={isRoot ? 11.5 : 10.5}
                    fontFamily="JetBrains Mono, monospace"
                    fontWeight={isOnPath || isRoot ? 700 : 500}
                  >
                    {isRoot
                      ? `ROOT ${shortHex(hash, 8, 6)}`
                      : isLeaf
                        ? `L${idx}: ${notes[idx]?.label.slice(0, 12) ?? "Note"}`
                        : shortHex(hash, 6, 4)}
                  </text>
                  {isLeaf && (
                    <text
                      x={pos.x}
                      y={pos.y + 13}
                      textAnchor="middle"
                      fill="#94a3b8"
                      fontSize={9.5}
                      fontFamily="JetBrains Mono, monospace"
                    >
                      {shortHex(hash, 6, 5)}
                    </text>
                  )}
                </g>
              );
            })
          )}
        </svg>
      </div>

      {activeNote && (
        <div className="kv-row" style={{ marginTop: 6, borderTop: "1px solid rgba(255,255,255,0.06)", paddingTop: 10 }}>
          <span className="kv-key">
            Selected Leaf #{safeIdx} ({activeNote.label}) · Pedersen C
          </span>
          <span className="kv-val" style={{ color: "var(--gold)" }}>
            0x{activeNote.pedersenCommitment.slice(0, 18)}...{activeNote.pedersenCommitment.slice(-10)}
          </span>
        </div>
      )}
    </div>
  );
}
