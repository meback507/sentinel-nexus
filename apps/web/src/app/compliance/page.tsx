"use client";

import React, { useEffect, useState } from "react";
import { AppShell } from "@/components/AppShell";
import { apiFetch } from "@/lib/api";

export default function CompliancePage() {
  const [compliance, setCompliance] = useState<Record<string, unknown> | null>(null);
  const [tgFile, setTgFile] = useState("src/payments/refund.py");
  const [tgCode, setTgCode] = useState("def process_refund(amount, user_id):\n    return {'ok': True}");
  const [tgOut, setTgOut] = useState<{ report?: { summary?: string; is_approved?: boolean; dfd_mermaid?: string }; markdown?: string } | null>(null);

  useEffect(() => {
    const pid = window.localStorage.getItem("nexus_project_id") || "";
    apiFetch<Record<string, unknown>>(pid ? `/compliance?project_id=${pid}` : "/compliance")
      .then(setCompliance)
      .catch(() => {});
  }, []);

  const runThreatGate = async () => {
    const res = await apiFetch<{ report?: { summary?: string; is_approved?: boolean; dfd_mermaid?: string }; markdown?: string }>(
      "/threatgate/scan",
      { method: "POST", body: JSON.stringify({ file_path: tgFile, code: tgCode }) }
    );
    setTgOut(res);
  };

  const frameworks = (compliance?.frameworks as Record<string, { score?: number; compliance_score?: number; status?: string }> | undefined) || {};

  return (
    <AppShell title="Compliance posture & ThreatGate STRIDE modeling">
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="rounded-card border border-border bg-surface p-4 space-y-3">
          <h2 className="text-sm font-semibold">Regulatory compliance standards (13 frameworks)</h2>
          <div className="space-y-2 max-h-96 overflow-y-auto">
            {Object.entries(frameworks).map(([name, info]) => {
              const pct = Math.round(info.compliance_score ?? info.score ?? 100);
              return (
                <div key={name} className="rounded border border-border bg-paper p-2.5 text-xs">
                  <div className="flex justify-between mb-1">
                    <span className="font-semibold">{name}</span>
                    <span className="font-mono tabular-nums">{pct}%</span>
                  </div>
                  <div className="h-1.5 rounded-full bg-surface-subtle overflow-hidden">
                    <div className="h-full bg-primary" style={{ width: `${pct}%` }} />
                  </div>
                </div>
              );
            })}
            {Object.keys(frameworks).length === 0 ? (
              <pre className="rounded border border-border bg-paper p-3 text-xs font-mono overflow-x-auto max-h-80">
                {JSON.stringify(compliance || { info: "Sign in to load portfolio compliance score." }, null, 2)}
              </pre>
            ) : null}
          </div>
        </div>

        <div className="rounded-card border border-border bg-surface p-4 space-y-3 text-xs">
          <h2 className="text-sm font-semibold">ThreatGate STRIDE & Ed25519 Architectural Analyzer</h2>
          <input
            value={tgFile}
            onChange={(e) => setTgFile(e.target.value)}
            className="w-full rounded border border-border bg-paper px-2.5 py-1.5 font-mono"
          />
          <textarea
            rows={5}
            value={tgCode}
            onChange={(e) => setTgCode(e.target.value)}
            className="w-full rounded border border-border bg-paper p-2.5 font-mono"
          />
          <button onClick={runThreatGate} className="px-3 py-1.5 rounded bg-primary text-primary-ink font-medium">
            Evaluate STRIDE & DFD graph
          </button>
          {tgOut ? (
            <div className="space-y-2">
              <div className="font-semibold">
                Verdict: {tgOut.report?.is_approved ? "APPROVED" : "ACTION REQUIRED"} — {tgOut.report?.summary}
              </div>
              <pre className="rounded border border-border bg-paper p-2.5 font-mono overflow-x-auto max-h-48">
                {tgOut.report?.dfd_mermaid || tgOut.markdown}
              </pre>
            </div>
          ) : null}
        </div>
      </div>
    </AppShell>
  );
}
