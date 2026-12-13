"use client";

import React, { useEffect, useState } from "react";
import { AppShell } from "@/components/AppShell";
import { ForecastBasisBadge, SeverityBadge } from "@/components/SeverityBadge";
import { apiFetch } from "@/lib/api";

interface ForecastSummary {
  portfolio_breach_prob_30d: number;
  active_findings_evaluated: number;
  incident_links_count: number;
  epss_model_version: string;
  basis_in_use: string;
  top_risks: Array<{
    finding_id: string;
    project_id: string;
    title: string;
    severity: string;
    breach_prob_30d: number;
    breach_prob_6m: number;
    breach_prob_12m: number;
    ci_low: number;
    ci_high: number;
    expected_loss_usd?: number | null;
    factors?: Array<{ name: string; weight: number }>;
    basis: string;
  }>;
}

export default function ForecastPage() {
  const [summary, setSummary] = useState<ForecastSummary | null>(null);
  const [whatIfFixed, setWhatIfFixed] = useState(false);
  const [incProjId, setIncProjId] = useState("");
  const [incCve, setIncCve] = useState("CVE-2024-0001");
  const [incMsg, setIncMsg] = useState<string | null>(null);

  const load = () => {
    const pid = window.localStorage.getItem("nexus_project_id") || "";
    setIncProjId(pid);
    apiFetch<ForecastSummary>(pid ? `/forecast/summary?project_id=${pid}` : "/forecast/summary")
      .then(setSummary)
      .catch(() => {});
  };

  useEffect(() => {
    load();
  }, []);

  const recordIncident = async (e: React.FormEvent) => {
    e.preventDefault();
    setIncMsg(null);
    try {
      await apiFetch("/incidents", {
        method: "POST",
        body: JSON.stringify({
          project_id: incProjId || summary?.top_risks[0]?.project_id || "default",
          finding_id: summary?.top_risks[0]?.finding_id,
          cve: incCve,
          source: "siem",
        }),
      });
      setIncMsg("Incident link recorded — triggers learned forecast calibration at 100+ links.");
      load();
    } catch (err) {
      setIncMsg(err instanceof Error ? err.message : "Failed to record incident link");
    }
  };

  const baseP30 = summary?.portfolio_breach_prob_30d ?? 0;
  const risks = summary?.top_risks || [];
  let simulatedP30 = baseP30;
  if (whatIfFixed && risks.length > 0) {
    let surv = 1.0;
    for (const r of risks.slice(5, 25)) {
      surv *= 1.0 - r.breach_prob_30d;
    }
    simulatedP30 = Math.max(0, Number((1.0 - surv).toFixed(4)));
  }

  return (
    <AppShell title="W4 · Calibrated Breach Forecast">
      <div className="grid grid-cols-1 md:grid-cols-4 gap-4 mb-6">
        <div className="rounded-card border border-border bg-surface p-4">
          <div className="text-xs text-ink-muted">30-day breach probability</div>
          <div className="mt-1 text-2xl font-semibold tabular-nums">
            {(simulatedP30 * 100).toFixed(1)}%
            {whatIfFixed ? <span className="ml-2 text-xs text-primary">(after top 5 fixes)</span> : null}
          </div>
          <button
            onClick={() => setWhatIfFixed(!whatIfFixed)}
            className="mt-2 px-2 py-0.5 rounded border border-border text-[11px] hover:bg-surface-subtle"
          >
            {whatIfFixed ? "Reset simulation" : "What-if: Fix top 5"}
          </button>
        </div>
        <div className="rounded-card border border-border bg-surface p-4">
          <div className="text-xs text-ink-muted">Calibration basis</div>
          <div className="mt-2">
            <ForecastBasisBadge basis={summary?.basis_in_use} />
          </div>
          <div className="mt-1 text-[11px] text-ink-muted">Transition @ 100+ incident links</div>
        </div>
        <div className="rounded-card border border-border bg-surface p-4">
          <div className="text-xs text-ink-muted">Linked incidents</div>
          <div className="mt-1 text-2xl font-semibold tabular-nums">{summary?.incident_links_count ?? 0}</div>
        </div>
        <div className="rounded-card border border-border bg-surface p-4">
          <div className="text-xs text-ink-muted">EPSS feed version</div>
          <div className="mt-1 text-sm font-mono">{summary?.epss_model_version || "—"}</div>
        </div>
      </div>

      {/* Record Incident + Horizon Curve */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6 mb-6">
        <div className="lg:col-span-2 rounded-card border border-border bg-surface p-4">
          <h2 className="text-sm font-semibold mb-1">Top risk hazard trajectory (30d / 90d / 180d with 90% CI)</h2>
          <p className="text-xs text-ink-muted mb-3">Shows calibrated upper/lower confidence interval across horizons</p>
          {risks[0] ? (
            <svg viewBox="0 0 380 120" className="w-full h-36">
              {(() => {
                const top = risks[0];
                const pts = [
                  { x: 40, y: 100 - top.breach_prob_30d * 80, lo: 100 - Math.max(0, top.breach_prob_30d - 0.1) * 80, hi: 100 - Math.min(1, top.breach_prob_30d + 0.1) * 80, lbl: "30d" },
                  { x: 190, y: 100 - top.breach_prob_6m * 80, lo: 100 - top.ci_low * 80, hi: 100 - top.ci_high * 80, lbl: "90d" },
                  { x: 340, y: 100 - top.breach_prob_12m * 80, lo: 100 - Math.max(0, top.breach_prob_12m - 0.12) * 80, hi: 100 - Math.min(1, top.breach_prob_12m + 0.12) * 80, lbl: "180d" },
                ];
                return (
                  <>
                    <polygon
                      fill="var(--signal-ai)"
                      fillOpacity="0.15"
                      points={`${pts[0].x},${pts[0].hi} ${pts[1].x},${pts[1].hi} ${pts[2].x},${pts[2].hi} ${pts[2].x},${pts[2].lo} ${pts[1].x},${pts[1].lo} ${pts[0].x},${pts[0].lo}`}
                    />
                    <polyline
                      fill="none"
                      stroke="var(--signal-ai)"
                      strokeWidth="2.5"
                      points={pts.map((p) => `${p.x},${p.y}`).join(" ")}
                    />
                    {pts.map((p) => (
                      <g key={p.lbl}>
                        <circle cx={p.x} cy={p.y} r="4" fill="var(--signal-ai)" />
                        <text x={p.x} y="115" textAnchor="middle" className="text-[10px] font-mono fill-[var(--ink-muted)]">
                          {p.lbl}
                        </text>
                      </g>
                    ))}
                  </>
                );
              })()}
            </svg>
          ) : (
            <div className="h-36 flex items-center justify-center text-xs text-ink-muted">No active risks to forecast.</div>
          )}
        </div>

        <form onSubmit={recordIncident} className="rounded-card border border-border bg-surface p-4 space-y-3 text-xs">
          <h2 className="text-sm font-semibold">Link incident / exploit feedback</h2>
          <p className="text-ink-muted">Feeds positive breach labels into Diagram 06 Forecast training jobs.</p>
          <input
            value={incCve}
            onChange={(e) => setIncCve(e.target.value)}
            placeholder="CVE or reference..."
            className="w-full rounded border border-border bg-paper px-2.5 py-1.5 font-mono"
          />
          <button type="submit" className="w-full py-1.5 rounded bg-primary text-primary-ink font-medium">
            Record incident link
          </button>
          {incMsg ? <div className="text-primary">{incMsg}</div> : null}
        </form>
      </div>

      {/* Findings Horizon Table */}
      <div className="rounded-card border border-border bg-surface p-4">
        <div className="overflow-x-auto">
          <table className="w-full text-xs">
            <thead>
              <tr className="border-b border-border text-left text-ink-muted">
                <th className="py-2 pr-3">Finding</th>
                <th className="py-2 px-3">Severity</th>
                <th className="py-2 px-3">30d</th>
                <th className="py-2 px-3">90d</th>
                <th className="py-2 px-3">180d</th>
                <th className="py-2 px-3">CI 90%</th>
                <th className="py-2 px-3">Expected Loss</th>
                <th className="py-2 pl-3">Basis &amp; Drivers</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-border tabular-nums">
              {risks.map((r) => (
                <tr key={r.finding_id}>
                  <td className="py-2 pr-3 font-medium">
                    <div>{r.title}</div>
                    {r.factors && r.factors.length > 0 ? (
                      <div className="mt-1 flex flex-wrap gap-1.5">
                        {r.factors.slice(0, 3).map((fc) => (
                          <span key={fc.name} className="inline-flex items-center gap-1 rounded bg-paper border border-border px-1.5 py-0.5 text-[10px] font-mono text-ink-muted">
                            {fc.name}: {fc.weight >= 0 ? `+${fc.weight}` : fc.weight}
                          </span>
                        ))}
                      </div>
                    ) : null}
                  </td>
                  <td className="py-2 px-3">
                    <SeverityBadge severity={r.severity} />
                  </td>
                  <td className="py-2 px-3 font-mono">{(r.breach_prob_30d * 100).toFixed(1)}%</td>
                  <td className="py-2 px-3 font-mono">{(r.breach_prob_6m * 100).toFixed(1)}%</td>
                  <td className="py-2 px-3 font-mono">{(r.breach_prob_12m * 100).toFixed(1)}%</td>
                  <td className="py-2 px-3 font-mono text-ink-muted">
                    [{(r.ci_low * 100).toFixed(0)}%, {(r.ci_high * 100).toFixed(0)}%]
                  </td>
                  <td className="py-2 px-3 font-mono">
                    {r.expected_loss_usd != null ? `$${Math.round(r.expected_loss_usd).toLocaleString()}` : "—"}
                  </td>
                  <td className="py-2 pl-3">
                    <ForecastBasisBadge basis={r.basis} />
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </AppShell>
  );
}
