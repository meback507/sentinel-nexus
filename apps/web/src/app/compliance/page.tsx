"use client";

import React, { useEffect, useState } from "react";
import { AppShell } from "@/components/AppShell";
import { apiFetch } from "@/lib/api";

export default function CompliancePage() {
  const [compliance, setCompliance] = useState<Record<string, unknown> | null>(null);
  const [tgFile, setTgFile] = useState("src/payments/refund.py");
  const [tgCode, setTgCode] = useState("def process_refund(amount, user_id):\n    return {'ok': True}");
  const [tgOut, setTgOut] = useState<{ report?: { summary?: string; is_approved?: boolean; dfd_mermaid?: string }; markdown?: string } | null>(null);

  // Wave 5: Policy-as-Code, Time-Bound Waivers, SLA Digest
  const [policyYaml, setPolicyYaml] = useState("");
  const [policyEval, setPolicyEval] = useState<Record<string, unknown> | null>(null);
  const [waivers, setWaivers] = useState<Array<{ id: string; finding_id?: string | null; rule_id?: string | null; reason: string; effective_status: string; expires_at: string; approved_by: string }>>([]);
  const [waiverTarget, setWaiverTarget] = useState("");
  const [waiverRule, setWaiverRule] = useState("");
  const [waiverReason, setWaiverReason] = useState("Scheduled remediation sprint exception");
  const [waiverDays, setWaiverDays] = useState("14");
  const [slaDigest, setSlaDigest] = useState<{ sla_compliance_pct?: number; avg_mttr_hours?: number; overdue_sla_count?: number; kev_exposure_count?: number; markdown_summary?: string } | null>(null);
  const [actionMsg, setActionMsg] = useState<string | null>(null);

  const loadGovernance = () => {
    const pid = window.localStorage.getItem("nexus_project_id") || "";
    const qs = pid ? `?project_id=${pid}` : "";
    apiFetch<Record<string, unknown>>(`/compliance${qs}`).then(setCompliance).catch(() => {});
    apiFetch<{ yaml?: string }>(`/policy${qs}`).then((p) => setPolicyYaml(p.yaml || "")).catch(() => {});
    apiFetch<{ items?: Array<{ id: string; finding_id?: string | null; rule_id?: string | null; reason: string; effective_status: string; expires_at: string; approved_by: string }> }>(`/waivers${qs}`)
      .then((w) => setWaivers(w.items || []))
      .catch(() => {});
    apiFetch<{ sla_compliance_pct?: number; avg_mttr_hours?: number; overdue_sla_count?: number; kev_exposure_count?: number; markdown_summary?: string }>(`/reports/sla-digest${qs}`)
      .then(setSlaDigest)
      .catch(() => {});
  };

  useEffect(() => {
    loadGovernance();
  }, []);

  const runThreatGate = async () => {
    const res = await apiFetch<{ report?: { summary?: string; is_approved?: boolean; dfd_mermaid?: string }; markdown?: string }>(
      "/threatgate/scan",
      { method: "POST", body: JSON.stringify({ file_path: tgFile, code: tgCode }) }
    );
    setTgOut(res);
  };

  const savePolicyYaml = async () => {
    setActionMsg(null);
    const pid = window.localStorage.getItem("nexus_project_id") || undefined;
    try {
      const res = await apiFetch<{ yaml?: string }>("/policy", {
        method: "PUT",
        body: JSON.stringify({ project_id: pid, yaml_text: policyYaml }),
      });
      if (res.yaml) setPolicyYaml(res.yaml);
      setActionMsg("Saved .sentinel-policy.yaml rule set.");
    } catch (e) {
      setActionMsg(e instanceof Error ? e.message : "Failed to save Policy-as-Code YAML (SecOps/Admin required)");
    }
  };

  const evaluatePolicy = async () => {
    setActionMsg(null);
    const pid = window.localStorage.getItem("nexus_project_id") || undefined;
    try {
      const res = await apiFetch<Record<string, unknown>>("/policy/evaluate", {
        method: "POST",
        body: JSON.stringify({ project_id: pid }),
      });
      setPolicyEval(res);
    } catch (e) {
      setActionMsg(e instanceof Error ? e.message : "Policy evaluation failed");
    }
  };

  const createWaiver = async (e: React.FormEvent) => {
    e.preventDefault();
    setActionMsg(null);
    const pid = window.localStorage.getItem("nexus_project_id") || undefined;
    try {
      await apiFetch("/waivers", {
        method: "POST",
        body: JSON.stringify({
          project_id: pid,
          finding_id: waiverTarget.trim() || undefined,
          rule_id: waiverRule.trim() || undefined,
          reason: waiverReason,
          expires_days: Number(waiverDays) || 14,
        }),
      });
      setWaiverTarget("");
      setWaiverRule("");
      setActionMsg("Issued time-bound waiver.");
      loadGovernance();
    } catch (err) {
      setActionMsg(err instanceof Error ? err.message : "Waiver creation failed (SecOps/Admin required)");
    }
  };

  const revokeWaiver = async (wid: string) => {
    await apiFetch(`/waivers/${wid}`, { method: "DELETE" });
    loadGovernance();
  };

  const dispatchDigest = async () => {
    setActionMsg(null);
    const pid = window.localStorage.getItem("nexus_project_id") || "";
    try {
      const res = await apiFetch<{ digest?: { sla_compliance_pct?: number } }>(`/reports/sla-digest/dispatch${pid ? `?project_id=${pid}` : ""}`, {
        method: "POST",
      });
      setActionMsg(`Dispatched SLA digest (${res.digest?.sla_compliance_pct ?? 100}% compliant) to configured Slack/Teams channels.`);
    } catch (e) {
      setActionMsg(e instanceof Error ? e.message : "Digest dispatch requires SecOps/Admin permission");
    }
  };

  const frameworks = (compliance?.frameworks as Record<string, { score?: number; compliance_score?: number; status?: string }> | undefined) || {};

  return (
    <AppShell title="Compliance, Policy-as-Code, Waivers & ThreatGate" onProjectChange={() => loadGovernance()}>
      {actionMsg ? (
        <div className="mb-4 rounded-card border border-primary/40 bg-primary/10 px-4 py-2 text-xs text-primary">{actionMsg}</div>
      ) : null}

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6 mb-6">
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

      {/* Wave 5: Policy-as-Code Studio, Time-Bound Waivers & SLA Digest */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6 text-xs">
        <div className="rounded-card border border-border bg-surface p-4 space-y-2.5">
          <h2 className="text-sm font-semibold">Policy-as-Code (.sentinel-policy.yaml)</h2>
          <textarea
            rows={9}
            value={policyYaml}
            onChange={(e) => setPolicyYaml(e.target.value)}
            aria-label="Policy as Code YAML"
            className="w-full rounded border border-border bg-paper p-2 font-mono text-[11px]"
          />
          <div className="flex flex-wrap gap-2">
            <button onClick={savePolicyYaml} className="px-3 py-1.5 rounded bg-primary text-primary-ink font-medium">
              Save Policy YAML
            </button>
            <button onClick={evaluatePolicy} className="px-3 py-1.5 rounded border border-border hover:bg-surface-subtle font-medium">
              Evaluate Gate + Waivers
            </button>
          </div>
          {policyEval ? (
            <pre className="rounded border border-border bg-paper p-2 font-mono text-[10px] overflow-x-auto max-h-40">
              {JSON.stringify(policyEval, null, 2)}
            </pre>
          ) : null}
        </div>

        <div className="rounded-card border border-border bg-surface p-4 space-y-2.5">
          <h2 className="text-sm font-semibold">Time-Bound Policy Waivers ({waivers.length})</h2>
          <form onSubmit={createWaiver} className="space-y-2">
            <div className="grid grid-cols-2 gap-2">
              <input value={waiverTarget} onChange={(e) => setWaiverTarget(e.target.value)} placeholder="Finding ID (optional)" className="rounded border border-border bg-paper px-2 py-1 font-mono" />
              <input value={waiverRule} onChange={(e) => setWaiverRule(e.target.value)} placeholder="Rule ID (e.g. SCA-CVE-...)" className="rounded border border-border bg-paper px-2 py-1 font-mono" />
            </div>
            <div className="flex gap-2">
              <input value={waiverReason} onChange={(e) => setWaiverReason(e.target.value)} required placeholder="Business justification" className="flex-1 rounded border border-border bg-paper px-2 py-1" />
              <input type="number" min="1" max="365" value={waiverDays} onChange={(e) => setWaiverDays(e.target.value)} className="w-16 rounded border border-border bg-paper px-2 py-1 font-mono" title="Days until expiry" />
              <button type="submit" className="px-3 py-1 rounded bg-primary text-primary-ink font-medium">
                Issue Waiver
              </button>
            </div>
          </form>
          <div className="divide-y divide-border max-h-48 overflow-y-auto">
            {waivers.map((w) => (
              <div key={w.id} className="py-1.5 flex items-center justify-between gap-2">
                <div className="min-w-0">
                  <div className="font-mono text-[11px] truncate">
                    {w.rule_id || w.finding_id} ·{" "}
                    <span className={w.effective_status === "active" ? "text-primary" : "text-ink-muted"}>{w.effective_status.toUpperCase()}</span>
                  </div>
                  <div className="text-[11px] text-ink-muted truncate">{w.reason} (exp {w.expires_at.slice(0, 10)})</div>
                </div>
                {w.effective_status === "active" ? (
                  <button onClick={() => revokeWaiver(w.id)} className="text-sev-critical hover:underline shrink-0">
                    Revoke
                  </button>
                ) : null}
              </div>
            ))}
          </div>
        </div>

        <div className="rounded-card border border-border bg-surface p-4 space-y-2.5">
          <div className="flex items-center justify-between">
            <h2 className="text-sm font-semibold">Scheduled SLA &amp; MTTR Digest</h2>
            <button onClick={dispatchDigest} className="px-2.5 py-1 rounded border border-border hover:bg-surface-subtle font-medium">
              Dispatch to ChatOps
            </button>
          </div>
          <div className="grid grid-cols-2 gap-2 font-mono">
            <div className="rounded border border-border bg-paper p-2">SLA Compliance: <strong>{slaDigest?.sla_compliance_pct ?? "—"}%</strong></div>
            <div className="rounded border border-border bg-paper p-2">Avg MTTR: <strong>{slaDigest?.avg_mttr_hours ?? 0}h</strong></div>
            <div className="rounded border border-border bg-paper p-2">Overdue SLA: <strong>{slaDigest?.overdue_sla_count ?? 0}</strong></div>
            <div className="rounded border border-border bg-paper p-2">Open KEVs: <strong>{slaDigest?.kev_exposure_count ?? 0}</strong></div>
          </div>
          <pre className="rounded border border-border bg-paper p-2.5 font-mono text-[11px] whitespace-pre-wrap max-h-44 overflow-y-auto">
            {slaDigest?.markdown_summary || "Sign in to load SLA & MTTR security digest."}
          </pre>
        </div>
      </div>
    </AppShell>
  );
}
