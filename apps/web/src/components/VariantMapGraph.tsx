"use client";

import React from "react";

export interface VariantNode {
  id: string;
  file_path: string;
  start_line: number;
  match_tier: "T1" | "T2" | "T3" | "structural" | "semantic" | "embedding" | string;
  similarity: number;
  confirmed?: number | boolean | null;
}

export function VariantMapGraph({
  rootLabel,
  variants,
  onSelect,
  selectedId,
}: {
  rootLabel: string;
  variants: VariantNode[];
  onSelect?: (v: VariantNode) => void;
  selectedId?: string;
}) {
  const cx = 240;
  const cy = 160;
  const radiusByTier: Record<string, number> = {
    T1: 72,
    structural: 72,
    T2: 112,
    semantic: 112,
    T3: 146,
    embedding: 146,
  };
  const labelByTier: Record<string, string> = {
    structural: "T1",
    semantic: "T2",
    embedding: "T3",
    T1: "T1",
    T2: "T2",
    T3: "T3",
  };

  return (
    <div className="rounded-card border border-border bg-surface p-4">
      <div className="flex items-center justify-between mb-2">
        <div>
          <h3 className="text-sm font-semibold text-ink">Variant Cluster Map</h3>
          <p className="text-xs text-ink-muted">
            Edge thickness reflects weighted similarity · ring marks AI-originated candidate
          </p>
        </div>
        <div className="flex items-center gap-3 text-[11px] text-ink-muted font-mono">
          <span>T1 Structural</span>
          <span>T2 Semantic</span>
          <span>T3 Embedding</span>
        </div>
      </div>

      <svg viewBox="0 0 480 325" className="w-full h-80 select-none">
        {[72, 112, 146].map((r, i) => (
          <circle
            key={r}
            cx={cx}
            cy={cy}
            r={r}
            fill="none"
            stroke="var(--border)"
            strokeDasharray={i === 2 ? "4 4" : undefined}
            strokeWidth={1}
          />
        ))}

        {variants.map((v, idx) => {
          const angle = (idx / Math.max(variants.length, 1)) * Math.PI * 2 - Math.PI / 2;
          const r = radiusByTier[v.match_tier] || 112;
          const nx = cx + Math.cos(angle) * r;
          const ny = cy + Math.sin(angle) * r;
          const isSelected = selectedId === v.id;
          const tierTag = labelByTier[v.match_tier] || "T2";
          const fill =
            v.confirmed === 1 || v.confirmed === true
              ? "var(--status-ok)"
              : v.confirmed === 0 || v.confirmed === false
              ? "var(--sev-low)"
              : "var(--signal-ai)";
          const shortName = v.file_path.split("/").slice(-1)[0];
          const edgeW = Math.max(1, v.similarity * 3.5);

          return (
            <g key={v.id} onClick={() => onSelect?.(v)} className="cursor-pointer">
              <line
                x1={cx}
                y1={cy}
                x2={nx}
                y2={ny}
                stroke={isSelected ? "var(--primary)" : "var(--border)"}
                strokeWidth={isSelected ? edgeW + 1 : edgeW}
                strokeDasharray={tierTag === "T3" ? "3 3" : undefined}
              />
              <circle cx={nx} cy={ny} r={isSelected ? 10.5 : 8} fill={fill} stroke="var(--surface)" strokeWidth={2} />
              <text x={nx} y={ny - 12} textAnchor="middle" className="text-[10px] font-mono fill-[var(--ink)]">
                {shortName}:{v.start_line}
              </text>
              <text x={nx} y={ny + 18} textAnchor="middle" className="text-[9px] font-mono fill-[var(--ink-muted)]">
                {tierTag} · {(v.similarity * 100).toFixed(0)}%
              </text>
            </g>
          );
        })}

        <circle cx={cx} cy={cy} r={16} fill="var(--sev-critical)" stroke="var(--surface)" strokeWidth={3} />
        <text x={cx} y={cy + 30} textAnchor="middle" className="text-[11px] font-semibold fill-[var(--ink)]">
          Seed: {rootLabel.slice(0, 30)}
        </text>
      </svg>
    </div>
  );
}
