import React from "react";
import { AlertCircle, AlertTriangle, Info, OctagonAlert, Shield, Sparkles } from "lucide-react";

const SEV_CONFIG: Record<string, { cls: string; Icon: React.ElementType }> = {
  CRITICAL: {
    cls: "border-sev-critical/40 bg-sev-critical/10 text-sev-critical",
    Icon: OctagonAlert,
  },
  HIGH: {
    cls: "border-sev-high/40 bg-sev-high/10 text-sev-high",
    Icon: AlertTriangle,
  },
  MEDIUM: {
    cls: "border-sev-medium/40 bg-sev-medium/10 text-sev-medium",
    Icon: AlertCircle,
  },
  LOW: {
    cls: "border-sev-low/40 bg-sev-low/10 text-sev-low",
    Icon: Shield,
  },
  INFO: {
    cls: "border-border bg-surface-subtle text-ink-muted",
    Icon: Info,
  },
};

export function SeverityBadge({ severity }: { severity: string }) {
  const norm = (severity || "MEDIUM").toUpperCase();
  const cfg = SEV_CONFIG[norm] || SEV_CONFIG.MEDIUM;
  const Icon = cfg.Icon;
  return (
    <span
      className={`inline-flex items-center gap-1 px-2 py-0.5 rounded text-[11px] font-semibold tracking-wide border tabular-nums ${cfg.cls}`}
    >
      <Icon className="h-3 w-3 shrink-0" aria-hidden="true" />
      <span>{norm}</span>
    </span>
  );
}

export function QuadrantBadge({ quadrant }: { quadrant?: string }) {
  const q = (quadrant || "ROUTINE").toUpperCase();
  const labelMap: Record<string, string> = {
    Q1: "Act now",
    ACT_NOW: "Act now",
    Q2: "Critical",
    CRITICAL_PATCH: "Critical",
    Q3: "Opportunistic",
    OPPORTUNISTIC: "Opportunistic",
    Q4: "Routine",
    ROUTINE: "Routine",
  };
  const isHot = q === "Q1" || q === "ACT_NOW";
  const isWarm = q === "Q2" || q === "CRITICAL_PATCH";
  const accent = isHot
    ? "border-sev-critical/40 text-sev-critical bg-sev-critical/5"
    : isWarm
    ? "border-sev-high/40 text-sev-high bg-sev-high/5"
    : "border-border text-ink-muted bg-surface-subtle";
  return (
    <span className={`inline-flex items-center px-1.5 py-0.5 rounded text-[11px] font-mono border tabular-nums ${accent}`}>
      {labelMap[q] || q}
    </span>
  );
}

export function AISignalBadge({ label, prob }: { label?: string; prob?: number }) {
  return (
    <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded text-[11px] font-medium border border-signal-ai/40 bg-signal-ai/10 text-signal-ai tabular-nums">
      <Sparkles className="h-3 w-3 shrink-0" aria-hidden="true" />
      <span>{label || "AI"}</span>
      {typeof prob === "number" ? <span className="font-mono">{(prob * 100).toFixed(0)}%</span> : null}
    </span>
  );
}

export function ForecastBasisBadge({ basis }: { basis?: string }) {
  const b = basis || "prior_only";
  const tone =
    b === "learned"
      ? "border-primary/40 bg-primary/10 text-primary"
      : b === "epss_blend"
      ? "border-signal-ai/40 bg-signal-ai/10 text-signal-ai"
      : "border-border bg-surface-subtle text-ink-muted";
  return (
    <span className={`inline-flex items-center px-2 py-0.5 rounded text-[11px] font-mono border ${tone}`}>
      {b}
    </span>
  );
}
