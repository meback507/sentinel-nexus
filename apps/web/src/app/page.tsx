"use client";

import React, { useEffect, useState } from "react";
import Link from "next/link";
import { AppShell } from "@/components/AppShell";
import { ForecastBasisBadge, QuadrantBadge, SeverityBadge } from "@/components/SeverityBadge";
import { apiFetch, FindingItem, getApiOrigin, getAuthToken, ScanItem } from "@/lib/api";

export default function OverviewPage() {
  const [projectId, setProjectId] = useState<string>("");
  const [findings, setFindings] = useState<FindingItem[]>([]);
  const [scans, setScans] = useState<ScanItem[]>([]);
  const [variantsCount, setVariantsCount] = useState<number>(0);
  const [forecast90, setForecast90] = useState<{ p: number; basis: string }>({ p: 0, basis: "prior_only" });
  const [error, setError] = useState<string | null>(null);

  const load = (pid?: string) => {
    const activePid = pid ?? projectId;
    const fQuery = activePid ? `/findings?project_id=${activePid}&limit=300` : "/findings?limit=300";
    Promise.all([
      apiFetch<{ items: FindingItem[] }>(fQuery),
      apiFetch<ScanItem[]>("/scans"),
      apiFetch<{ portfolio_breach_prob_30d?: number; basis_in_use?: string; top_risks?: Array<{ breach_prob_6m: number }> }>(
        activePid ? `/forecast/summary?project_id=${activePid}` : "/forecast/summary"
      ),
    ])
      .then(([f, s, fc]) => {
        const items = f.items || [];
        setFindings(items);
        setScans(activePid ? s.filter((x) => x.project_id === activePid) : s);
        const top6m = fc.top_risks?.[0]?.breach_prob_6m ?? fc.portfolio_breach_prob_30d ?? 0;
        setForecast90({ p: top6m, basis: fc.basis_in_use || "prior_only" });
        const totalVars = items.reduce((acc, item) => acc + (item.nexus_score?.fp_decision === "needs_review" ? 1 : 0), 0);
        setVariantsCount(totalVars);
        setError(null);
      })
      .catch((err) => setError(err instanceof Error ? err.message : "Authentication required"));
  };

  useEffect(() => {
    const stored = window.localStorage.getItem("nexus_project_id") || "";
    setProjectId(stored);
    load(stored);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const active = findings.filter((f) => !["resolved", "fixed", "false_positive"].includes(f.status));
  const actNowCount = active.filter((f) => f.quadrant === "Q1" || f.quadrant === "ACT_NOW").length;
  const needsReviewCount = active.filter((f) => f.nexus_score?.fp_decision === "needs_review" || f.status === "open").length;

  const quadCounts = [
    { label: "Act now", key: ["Q1", "ACT_NOW"], color: "bg-sev-critical" },
    { label: "Critical patch", key: ["Q2", "CRITICAL_PATCH"], color: "bg-sev-high" },
    { label: "Opportunistic", key: ["Q3", "OPPORTUNISTIC"], color: "bg-sev-medium" },
    { label: "Routine", key: ["Q4", "ROUTINE"], color: "bg-sev-low" },
  ].map((g) => ({
    ...g,
    count: active.filter((f) => g.key.includes(String(f.quadrant || "ROUTINE").toUpperCase())).length,
  }));

  // 6-sprint risk sparkline points
  const chartScans = [...scans].slice(0, 6).reverse();
  const maxRisk = Math.max(100, ...chartScans.map((s) => s.composite_risk_score || 0));

  const downloadReport = (scanId: string, fmt: string) => {
    const tok = getAuthToken();
    fetch(`${getApiOrigin()}/api/v1/scans/${scanId}/export?fmt=${fmt}`, {
      headers: tok ? { Authorization: `Bearer ${tok}` } : {},
    })
      .then((r) => r.blob())
      .then((blob) => {
        const url = URL.createObjectURL(blob);
        const a = document.createElement("a");
        a.href = url;
        a.download = `nexus-${scanId.slice(0, 8)}.${fmt}`;
        a.click();
        URL.revokeObjectURL(url);
      })
      .catch(() => {});
  };

  return (
    <AppShell title="W1 · Portfolio risk overview" onProjectChange={(pid) => { setProjectId(pid); load(pid); }} onScanComplete={() => load()}>
      {error ? (
        <div className="mb-4 rounded-card border border-border bg-surface p-4 text-xs text-ink-muted flex items-center justify-between">
          <span>Sign in to view live scans, triage queues, and ML risk forecasts.</span>
          <Link href="/login" className="text-primary font-medium hover:underline">
            Sign in →
          </Link>
        </div>
      ) : null}

      {/* Needs action today strip (W1) */}
      <div className="mb-2 text-xs font-medium text-ink-muted">Needs action today</div>
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4 mb-6">
        <Link href="/findings" className="rounded-card border border-border bg-surface p-4 hover:border-primary/50 transition-colors">
          <div className="text-xs text-ink-muted">Act now</div>
          <div className="mt-1 text-2xl font-semibold text-sev-critical tabular-nums">{actNowCount}</div>
          <div className="mt-1 text-[11px] font-mono text-ink-muted">SLA 48h · highest exploit likelihood</div>
        </Link>
        <Link href="/review-queue" className="rounded-card border border-border bg-surface p-4 hover:border-primary/50 transition-colors">
          <div className="text-xs text-ink-muted">Needs review</div>
          <div className="mt-1 text-2xl font-semibold tabular-nums">{needsReviewCount}</div>
          <div className="mt-1 text-[11px] font-mono text-signal-ai">Active learning uncertainty queue</div>
        </Link>
        <Link href="/variants" className="rounded-card border border-border bg-surface p-4 hover:border-primary/50 transition-colors">
          <div className="text-xs text-ink-muted">Flagged for triage / variants</div>
          <div className="mt-1 text-2xl font-semibold tabular-nums">{variantsCount}</div>
          <div className="mt-1 text-[11px] font-mono text-ink-muted">Open Variant Map ▸</div>
        </Link>
        <Link href="/forecast" className="rounded-card border border-border bg-surface p-4 hover:border-primary/50 transition-colors">
          <div className="text-xs text-ink-muted">Forecast: 90-day incident risk</div>
          <div className="mt-1 flex items-baseline gap-2">
            <span className="text-2xl font-semibold tabular-nums">{(forecast90.p * 100).toFixed(0)}%</span>
            <ForecastBasisBadge basis={forecast90.basis} />
          </div>
          <div className="mt-1 text-[11px] text-ink-muted">Calibrated horizon curve</div>
        </Link>
      </div>

      {/* Risk Over Time SVG + Quadrants Stacked Bar */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6 mb-6">
        <div className="rounded-card border border-border bg-surface p-4">
          <h2 className="text-sm font-semibold mb-1">Risk over time (recent scans)</h2>
          <p className="text-xs text-ink-muted mb-3">Composite portfolio risk score across latest 6 scan runs</p>
          {chartScans.length > 0 ? (
            <svg viewBox="0 0 360 110" className="w-full h-32">
              <line x1="20" y1="90" x2="345" y2="90" stroke="var(--border)" strokeWidth="1" />
              <polyline
                fill="none"
                stroke="var(--primary)"
                strokeWidth="2.5"
                points={chartScans
                  .map((s, idx) => {
                    const x = 30 + (idx / Math.max(1, chartScans.length - 1)) * 300;
                    const y = 85 - ((s.composite_risk_score || 0) / maxRisk) * 65;
                    return `${x},${y}`;
                  })
                  .join(" ")}
              />
              {chartScans.map((s, idx) => {
                const x = 30 + (idx / Math.max(1, chartScans.length - 1)) * 300;
                const y = 85 - ((s.composite_risk_score || 0) / maxRisk) * 65;
                return (
                  <g key={s.id}>
                    <circle cx={x} cy={y} r="3.5" fill="var(--primary)" />
                    <text x={x} y="104" textAnchor="middle" className="text-[9px] font-mono fill-[var(--ink-muted)]">
                      #{s.id.slice(0, 4)}
                    </text>
                  </g>
                );
              })}
            </svg>
          ) : (
            <div className="h-32 flex items-center justify-center text-xs text-ink-muted">
              Trigger a scan using &ldquo;Scan now&rdquo; above to chart risk trajectory.
            </div>
          )}
        </div>

        <div className="rounded-card border border-border bg-surface p-4">
          <h2 className="text-sm font-semibold mb-1">Findings by quadrant</h2>
          <p className="text-xs text-ink-muted mb-4">Active findings grouped by SLA priority</p>
          <div className="space-y-3">
            {quadCounts.map((q) => {
              const pct = active.length ? Math.round((q.count / active.length) * 100) : 0;
              return (
                <div key={q.label}>
                  <div className="flex justify-between text-xs mb-1">
                    <span className="font-medium">{q.label}</span>
                    <span className="font-mono text-ink-muted tabular-nums">
                      {q.count} ({pct}%)
                    </span>
                  </div>
                  <div className="h-2 rounded-full bg-surface-subtle overflow-hidden">
                    <div className={`h-full ${q.color}`} style={{ width: `${pct}%` }} />
                  </div>
                </div>
              );
            })}
          </div>
        </div>
      </div>

      {/* Model Health Ribbon + Recent Activity & Top Findings */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        <div className="rounded-card border border-border bg-surface p-4 space-y-2">
          <h2 className="text-sm font-semibold">Recent scans & exports</h2>
          <div className="divide-y divide-border text-xs">
            {scans.slice(0, 5).map((s) => (
              <div key={s.id} className="py-2 flex items-center justify-between gap-2">
                <div className="min-w-0">
                  <div className="font-medium truncate">{s.project_name}</div>
                  <div className="font-mono text-[11px] text-ink-muted">
                    {s.scan_type} · {s.total_findings} findings · {s.status}
                  </div>
                </div>
                <div className="flex gap-1 shrink-0">
                  {["sarif", "vex", "pdf"].map((fmt) => (
                    <button
                      key={fmt}
                      onClick={() => downloadReport(s.id, fmt)}
                      className="px-1.5 py-0.5 rounded border border-border font-mono text-[10px] hover:bg-surface-subtle uppercase"
                    >
                      {fmt}
                    </button>
                  ))}
                </div>
              </div>
            ))}
            {scans.length === 0 ? <div className="py-4 text-ink-muted">No scans recorded yet.</div> : null}
          </div>
        </div>

        <div className="lg:col-span-2 rounded-card border border-border bg-surface p-4">
          <div className="flex items-center justify-between mb-3">
            <h2 className="text-sm font-semibold">Priority findings queue</h2>
            <Link href="/findings" className="text-xs text-primary font-medium hover:underline">
              Open 3-pane triage →
            </Link>
          </div>
          <div className="divide-y divide-border">
            {active.slice(0, 5).map((f) => (
              <div key={f.id} className="py-2.5 flex items-center justify-between gap-4">
                <div className="min-w-0">
                  <div className="flex items-center gap-2">
                    <SeverityBadge severity={f.severity} />
                    <QuadrantBadge quadrant={f.quadrant} />
                    <span className="text-xs font-medium truncate">{f.title}</span>
                  </div>
                  <div className="text-[11px] text-ink-muted font-mono truncate mt-0.5">
                    {f.file_path}:{f.line_start}
                  </div>
                </div>
                <div className="shrink-0 text-right tabular-nums">
                  <div className="text-sm font-semibold">{(f.composite_risk_score || 0).toFixed(1)}</div>
                  <div className="text-[11px] text-ink-muted">SLA {f.sla_days}d</div>
                </div>
              </div>
            ))}
            {active.length === 0 ? <div className="py-6 text-center text-xs text-ink-muted">Zero active findings.</div> : null}
          </div>
        </div>
      </div>
    </AppShell>
  );
}
