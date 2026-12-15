"use client";

import React, { useEffect, useState } from "react";
import { CheckCircle2, ShieldAlert } from "lucide-react";
import { AppShell } from "@/components/AppShell";
import { SeverityBadge } from "@/components/SeverityBadge";
import { apiFetch, FindingItem } from "@/lib/api";

export default function FixesWorkbenchPage() {
  const [findings, setFindings] = useState<FindingItem[]>([]);
  const [selected, setSelected] = useState<FindingItem | null>(null);
  const [batchIds, setBatchIds] = useState<string[]>([]);
  const [diffText, setDiffText] = useState("");
  const [wsPath, setWsPath] = useState(".");
  const [verifyRes, setVerifyRes] = useState<{ passed?: boolean; details?: string; finding_eliminated?: boolean } | null>(null);
  const [batchMsg, setBatchMsg] = useState<string | null>(null);
  const [errMsg, setErrMsg] = useState<string | null>(null);
  const [campaigns, setCampaigns] = useState<Array<{ id: string; name: string; total_targets: number; patched_count: number; pr_count: number; created_at: string; results?: Array<{ project_name: string; verified_count: number; pr?: { pr_url?: string } }> }>>([]);
  const [campName, setCampName] = useState("Q4 CWE/KEV Remediation Sprint");
  const [campCwe, setCampCwe] = useState("");
  const [campKevOnly, setCampKevOnly] = useState(false);

  const loadFixData = () => {
    const pid = window.localStorage.getItem("nexus_project_id") || "";
    const q = pid ? `/findings?project_id=${pid}&limit=100` : "/findings?limit=100";
    apiFetch<{ items: FindingItem[] }>(q)
      .then((res) => {
        const open = (res.items || []).filter((f) => f.status !== "mitigated" && f.status !== "resolved");
        setFindings(open);
        if (open.length) setSelected(open[0]);
      })
      .catch(() => {});
    apiFetch<{ items: Array<{ id: string; name: string; total_targets: number; patched_count: number; pr_count: number; created_at: string; results?: Array<{ project_name: string; verified_count: number; pr?: { pr_url?: string } }> }> }>("/findings/campaigns")
      .then((c) => setCampaigns(c.items || []))
      .catch(() => {});
  };

  useEffect(() => {
    loadFixData();
  }, []);

  const synthesize = async () => {
    if (!selected) return;
    setErrMsg(null);
    setBatchMsg(null);
    setVerifyRes(null);
    try {
      const res = await apiFetch<{
        llm_provider?: string;
        patches: Array<{ unified_diff: string; explanation?: string; origin?: string }>;
      }>(`/findings/${selected.id}/fix`, { method: "POST" });
      const p = res.patches?.[0];
      setDiffText(p?.unified_diff || "");
      if (p) {
        const src = p.origin === "llm" ? `LLM (${res.llm_provider || "live"})` : "deterministic synthesizer";
        setBatchMsg(`Recommendation (${src}): ${p.explanation || "Patch ready to verify."}`);
      }
    } catch (e) {
      setErrMsg(e instanceof Error ? e.message : "Could not propose fix");
    }
  };

  const applyAndVerify = async () => {
    if (!selected) return;
    setErrMsg(null);
    try {
      const res = await apiFetch<{ verification: { passed: boolean; details: string; finding_eliminated: boolean } }>(
        `/findings/${selected.id}/apply-fix`,
        {
          method: "POST",
          body: JSON.stringify({ diff_unified: diffText || undefined, workspace_path: wsPath, create_pr: true }),
        }
      );
      setVerifyRes(res.verification);
    } catch (e) {
      setErrMsg(e instanceof Error ? e.message : "Verification gate blocked patch");
    }
  };

  const toggleBatchId = (id: string) => {
    setBatchIds((prev) => (prev.includes(id) ? prev.filter((x) => x !== id) : [...prev, id]));
  };

  const runBatchPR = async () => {
    if (batchIds.length === 0) return;
    setErrMsg(null);
    setBatchMsg(null);
    try {
      const res = await apiFetch<{ verified_finding_ids: string[]; skipped: Array<{ finding_id: string }> }>("/findings/batch-pr", {
        method: "POST",
        body: JSON.stringify({ finding_ids: batchIds, workspace_path: wsPath || undefined }),
      });
      setBatchMsg(`Batch PR bundled ${res.verified_finding_ids.length} verified fix(es); skipped ${res.skipped.length}.`);
    } catch (e) {
      setErrMsg(e instanceof Error ? e.message : "Batch PR failed");
    }
  };

  const launchCampaign = async (e: React.FormEvent) => {
    e.preventDefault();
    setErrMsg(null);
    setBatchMsg(null);
    try {
      const res = await apiFetch<{ name: string; total_targets: number; patched_count: number; pr_count: number }>("/findings/campaigns", {
        method: "POST",
        body: JSON.stringify({
          name: campName,
          cwe_id: campCwe.trim() || undefined,
          only_kev: campKevOnly,
          workspace_path: wsPath || undefined,
        }),
      });
      setBatchMsg(`Campaign '${res.name}' verified ${res.patched_count}/${res.total_targets} findings across ${res.pr_count} repo PR(s).`);
      loadFixData();
    } catch (e) {
      setErrMsg(e instanceof Error ? e.message : "Campaign launch failed (SecOps/Admin required)");
    }
  };

  return (
    <AppShell title="W7 · Verification-gated fixes & PRs">
      <div className="mb-4 flex flex-wrap items-center justify-between gap-3 rounded-card border border-border bg-surface px-4 py-2.5 text-xs">
        <span className="text-ink-muted">
          Selected for composite Batch PR: <strong className="text-ink tabular-nums">{batchIds.length}</strong> finding(s)
        </span>
        <button
          onClick={runBatchPR}
          disabled={batchIds.length === 0}
          className="px-3 py-1 rounded bg-primary text-primary-ink font-medium disabled:opacity-40"
        >
          Verify &amp; open Batch PR ({batchIds.length})
        </button>
      </div>
      {batchMsg ? (
        <div className="mb-4 rounded-card border border-primary/40 bg-primary/10 px-4 py-2 text-xs text-primary">{batchMsg}</div>
      ) : null}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        <div className="lg:col-span-4 rounded-card border border-border bg-surface p-3 max-h-[75vh] overflow-y-auto divide-y divide-border">
          {findings.map((f) => (
            <div
              key={f.id}
              className={`flex items-start gap-2 py-2.5 px-2 hover:bg-surface-subtle ${
                selected?.id === f.id ? "bg-primary/5 border-l-2 border-l-primary" : ""
              }`}
            >
              <input
                type="checkbox"
                checked={batchIds.includes(f.id)}
                onChange={() => toggleBatchId(f.id)}
                aria-label={`Select ${f.title} for batch PR`}
                className="mt-1 accent-primary"
              />
              <button
                onClick={() => {
                  setSelected(f);
                  setDiffText(f.proposed_patches?.[0]?.unified_diff || "");
                  setVerifyRes(null);
                  setErrMsg(null);
                }}
                className="flex-1 text-left min-w-0"
              >
                <div className="flex items-center justify-between gap-2 mb-1">
                  <SeverityBadge severity={f.severity} />
                  <span className="font-mono text-[11px] text-ink-muted truncate">{f.file_path}</span>
                </div>
                <div className="text-xs font-medium truncate">{f.title}</div>
              </button>
            </div>
          ))}
        </div>

        <div className="lg:col-span-8 rounded-card border border-border bg-surface p-4 space-y-4">
          {selected ? (
            <>
              <div className="flex items-center justify-between gap-4">
                <div>
                  <h2 className="text-sm font-semibold">{selected.title}</h2>
                  <p className="text-xs font-mono text-ink-muted">
                    {selected.file_path}:{selected.line_start}
                  </p>
                </div>
                <button onClick={synthesize} className="px-3 py-1.5 rounded bg-signal-ai text-white text-xs font-medium">
                  Generate patch diff
                </button>
              </div>

              <div>
                <label className="block text-xs font-medium mb-1">Unified diff preview / edit</label>
                <textarea
                  rows={8}
                  value={diffText}
                  onChange={(e) => setDiffText(e.target.value)}
                  placeholder="Unified diff appears here..."
                  className="w-full rounded border border-border bg-paper p-3 text-xs font-mono"
                />
              </div>

              <div className="flex items-center gap-3">
                <input
                  value={wsPath}
                  onChange={(e) => setWsPath(e.target.value)}
                  className="flex-1 rounded border border-border bg-paper px-2.5 py-1.5 text-xs font-mono"
                  placeholder="Local workspace directory for sandbox re-scan"
                />
                <button onClick={applyAndVerify} className="px-4 py-1.5 rounded bg-primary text-primary-ink text-xs font-medium">
                  Run verification gate & open PR
                </button>
              </div>

              {verifyRes ? (
                <div className="rounded border border-primary/40 bg-primary/10 p-3 text-xs flex items-center gap-2 text-primary">
                  <CheckCircle2 className="h-4 w-4 shrink-0" />
                  <span>
                    {verifyRes.passed ? "Verified" : "Failed"} — {verifyRes.details}
                  </span>
                </div>
              ) : null}
              {errMsg ? (
                <div className="rounded border border-sev-critical/40 bg-sev-critical/10 p-3 text-xs flex items-center gap-2 text-sev-critical">
                  <ShieldAlert className="h-4 w-4 shrink-0" />
                  <span>{errMsg}</span>
                </div>
              ) : null}
            </>
          ) : (
            <div className="py-12 text-center text-xs text-ink-muted">No open remediations found.</div>
          )}
        </div>
      </div>

      {/* Wave 6: Cross-Repo Remediation Campaign Orchestrator */}
      <div className="mt-6 rounded-card border border-border bg-surface p-4 space-y-3 text-xs">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h2 className="text-sm font-semibold">Cross-Repo Remediation Campaign Orchestrator ({campaigns.length})</h2>
            <p className="text-ink-muted">Batch verified fixes &amp; PR sets across every repository matching a shared CWE or CISA KEV.</p>
          </div>
        </div>
        <form onSubmit={launchCampaign} className="flex flex-wrap items-center gap-2">
          <input value={campName} onChange={(e) => setCampName(e.target.value)} required placeholder="Campaign name" className="flex-1 min-w-[180px] rounded border border-border bg-paper px-2.5 py-1.5" />
          <input value={campCwe} onChange={(e) => setCampCwe(e.target.value)} placeholder="Target CWE (e.g. CWE-89)" className="w-40 rounded border border-border bg-paper px-2.5 py-1.5 font-mono" />
          <label className="inline-flex items-center gap-1.5">
            <input type="checkbox" checked={campKevOnly} onChange={(e) => setCampKevOnly(e.target.checked)} className="accent-primary" />
            <span>CISA KEV only</span>
          </label>
          <button type="submit" className="px-3.5 py-1.5 rounded bg-primary text-primary-ink font-medium">
            Launch Cross-Repo Campaign
          </button>
        </form>
        <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
          {campaigns.map((cmp) => {
            const pct = cmp.total_targets > 0 ? Math.round((cmp.patched_count / cmp.total_targets) * 100) : 100;
            return (
              <div key={cmp.id} className="rounded border border-border bg-paper p-3 space-y-1.5">
                <div className="flex items-center justify-between font-semibold">
                  <span>{cmp.name}</span>
                  <span className="font-mono text-primary">{cmp.patched_count}/{cmp.total_targets} fixed ({pct}%) · {cmp.pr_count} PR(s)</span>
                </div>
                <div className="h-1.5 rounded-full bg-surface-subtle overflow-hidden">
                  <div className="h-full bg-primary" style={{ width: `${pct}%` }} />
                </div>
              </div>
            );
          })}
        </div>
      </div>
    </AppShell>
  );
}
