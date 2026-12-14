"use client";

import React, { useEffect, useState } from "react";
import { AppShell } from "@/components/AppShell";
import { apiFetch, getApiOrigin, getAuthToken } from "@/lib/api";

export default function IntegrationsPage() {
  const [webhooks, setWebhooks] = useState<Record<string, unknown> | null>(null);
  const [auditOk, setAuditOk] = useState<Record<string, unknown> | null>(null);
  const [policy, setPolicy] = useState<Record<string, unknown> | null>(null);
  const [prCheckRes, setPrCheckRes] = useState<Record<string, unknown> | null>(null);
  const [slaRes, setSlaRes] = useState<Record<string, unknown> | null>(null);
  const [chatOpsCard, setChatOpsCard] = useState<Record<string, unknown> | null>(null);
  const [actionMsg, setActionMsg] = useState<string | null>(null);

  useEffect(() => {
    apiFetch<Record<string, unknown>>("/integrations/webhooks").then(setWebhooks).catch(() => {});
    apiFetch<Record<string, unknown>>("/audit/verify").then(setAuditOk).catch(() => {});
    apiFetch<Record<string, unknown>>("/policies").then(setPolicy).catch(() => {});
  }, []);

  const runPrCheck = async () => {
    setActionMsg(null);
    const pid = window.localStorage.getItem("nexus_project_id") || "";
    if (!pid) {
      setActionMsg("Select a project in header first to run PR Security Gate check.");
      return;
    }
    try {
      const res = await apiFetch<Record<string, unknown>>("/ci/pr-check", {
        method: "POST",
        body: JSON.stringify({ project_id: pid, commit_sha: "HEAD", pr_number: 101 }),
      });
      setPrCheckRes(res);
    } catch (e) {
      setActionMsg(e instanceof Error ? e.message : "PR check evaluation failed");
    }
  };

  const runSlaSweep = async () => {
    setActionMsg(null);
    try {
      const res = await apiFetch<Record<string, unknown>>("/policies/sla-escalate", { method: "POST" });
      setSlaRes(res);
    } catch (e) {
      setActionMsg(e instanceof Error ? e.message : "SLA sweep requires SecOps/Admin permission");
    }
  };

  const previewChatOps = async (provider: "slack" | "teams") => {
    setActionMsg(null);
    try {
      const fList = await apiFetch<{ items: Array<{ id: string }> }>("/findings?limit=1");
      const fid = fList.items?.[0]?.id;
      if (!fid) {
        setActionMsg("Run a scan first to preview an interactive ChatOps alert card.");
        return;
      }
      const res = await apiFetch<Record<string, unknown>>("/integrations/webhooks/chatops/card", {
        method: "POST",
        body: JSON.stringify({ finding_id: fid, provider }),
      });
      setChatOpsCard(res);
    } catch (e) {
      setActionMsg(e instanceof Error ? e.message : "Could not generate ChatOps card");
    }
  };

  const downloadVsix = () => {
    setActionMsg(null);
    const tok = getAuthToken();
    fetch(`${getApiOrigin()}/api/v1/integrations/ide/extension.vsix`, {
      headers: tok ? { Authorization: `Bearer ${tok}` } : {},
    })
      .then((r) => {
        if (!r.ok) throw new Error(`HTTP ${r.status}`);
        return r.blob();
      })
      .then((blob) => {
        const url = URL.createObjectURL(blob);
        const a = document.createElement("a");
        a.href = url;
        a.download = "sentinel-appsec-ide-1.0.0.vsix";
        a.click();
        URL.revokeObjectURL(url);
        setActionMsg("Downloaded sentinel-appsec-ide-1.0.0.vsix — install with `code --install-extension sentinel-appsec-ide-1.0.0.vsix`.");
      })
      .catch((err) => setActionMsg(err instanceof Error ? err.message : "VSIX download failed (sign in first)"));
  };

  return (
    <AppShell title="Integrations, PR Gate Bot, SLA & ChatOps">
      <div className="mb-4 flex flex-wrap gap-2">
        <button onClick={runPrCheck} className="px-3 py-1.5 rounded bg-primary text-primary-ink text-xs font-medium">
          Run PR Security Gate + ThreatGate Check
        </button>
        <button onClick={runSlaSweep} className="px-3 py-1.5 rounded border border-border bg-surface text-xs font-medium hover:bg-surface-subtle">
          Evaluate Scheduled SLA Escalations
        </button>
        <button onClick={() => previewChatOps("slack")} className="px-3 py-1.5 rounded border border-border bg-surface text-xs font-medium hover:bg-surface-subtle">
          Preview Slack Interactive Card
        </button>
        <button onClick={() => previewChatOps("teams")} className="px-3 py-1.5 rounded border border-border bg-surface text-xs font-medium hover:bg-surface-subtle">
          Preview MS Teams Card
        </button>
      </div>

      {actionMsg ? (
        <div className="mb-4 rounded-card border border-primary/40 bg-primary/10 px-4 py-2 text-xs text-primary">{actionMsg}</div>
      ) : null}

      <div className="mb-6 rounded-card border border-border bg-surface p-4 flex flex-col lg:flex-row lg:items-center justify-between gap-4">
        <div className="space-y-1">
          <h2 className="text-sm font-semibold">IDE Extension (VS Code / Cursor / Antigravity) &amp; AI Agent MCP</h2>
          <p className="text-xs text-ink-muted">
            Live Source → Flow → Sink gutter taint traces, P(FP) reasoning on hover, verified NexusFixer Code Actions (Ctrl+.), and pre-write MCP guardrails.
          </p>
          <div className="flex flex-wrap gap-2 pt-1 font-mono text-[11px] text-ink-muted">
            <span className="rounded border border-border bg-paper px-2 py-0.5">code --install-extension sentinel-appsec-ide-1.0.0.vsix</span>
            <span className="rounded border border-border bg-paper px-2 py-0.5">python -m nexus_mcp.server</span>
          </div>
        </div>
        <div className="shrink-0">
          <button
            onClick={downloadVsix}
            className="px-3.5 py-2 rounded bg-primary text-primary-ink text-xs font-medium hover:opacity-95"
          >
            Download IDE Plugin (.vsix)
          </button>
        </div>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-4 mb-6">
        <div className="rounded-card border border-border bg-surface p-4">
          <h2 className="text-sm font-semibold mb-2">Webhooks & HMAC Config</h2>
          <pre className="text-xs font-mono bg-paper p-2.5 rounded border border-border overflow-x-auto max-h-56">
            {JSON.stringify(webhooks || {}, null, 2)}
          </pre>
        </div>
        <div className="rounded-card border border-border bg-surface p-4">
          <h2 className="text-sm font-semibold mb-2">CI Quality Gate Policy</h2>
          <pre className="text-xs font-mono bg-paper p-2.5 rounded border border-border overflow-x-auto max-h-56">
            {JSON.stringify(policy || {}, null, 2)}
          </pre>
        </div>
        <div className="rounded-card border border-border bg-surface p-4">
          <h2 className="text-sm font-semibold mb-2">Tamper-Evident Audit Log Chain</h2>
          <pre className="text-xs font-mono bg-paper p-2.5 rounded border border-border overflow-x-auto max-h-56">
            {JSON.stringify(auditOk || {}, null, 2)}
          </pre>
        </div>
      </div>

      {(prCheckRes || slaRes || chatOpsCard) ? (
        <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
          {prCheckRes ? (
            <div className="rounded-card border border-border bg-surface p-4">
              <h2 className="text-sm font-semibold mb-2">PR Gate & ThreatGate Sign-Off Output</h2>
              <pre className="text-[11px] font-mono bg-paper p-2.5 rounded border border-border overflow-x-auto max-h-64">
                {JSON.stringify(prCheckRes, null, 2)}
              </pre>
            </div>
          ) : null}
          {slaRes ? (
            <div className="rounded-card border border-border bg-surface p-4">
              <h2 className="text-sm font-semibold mb-2">SLA Breach Escalation Result</h2>
              <pre className="text-[11px] font-mono bg-paper p-2.5 rounded border border-border overflow-x-auto max-h-64">
                {JSON.stringify(slaRes, null, 2)}
              </pre>
            </div>
          ) : null}
          {chatOpsCard ? (
            <div className="rounded-card border border-border bg-surface p-4">
              <h2 className="text-sm font-semibold mb-2">Signed ChatOps Action Card</h2>
              <pre className="text-[11px] font-mono bg-paper p-2.5 rounded border border-border overflow-x-auto max-h-64">
                {JSON.stringify(chatOpsCard, null, 2)}
              </pre>
            </div>
          ) : null}
        </div>
      ) : null}
    </AppShell>
  );
}
