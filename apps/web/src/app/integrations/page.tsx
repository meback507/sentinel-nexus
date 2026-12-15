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
  const [deliveries, setDeliveries] = useState<Array<Record<string, unknown>>>([]);
  const [k8sImage, setK8sImage] = useState("nginx:1.27-alpine");
  const [k8sSeal, setK8sSeal] = useState("");
  const [k8sRes, setK8sRes] = useState<Record<string, unknown> | null>(null);
  const [harText, setHarText] = useState('{"log":{"entries":[{"request":{"method":"GET","url":"https://app.local/api/users/42","headers":[]},"response":{"status":200,"headers":[{"name":"Set-Cookie","value":"sid=abc"}]}}]}}');
  const [domHtml, setDomHtml] = useState("<script>el.innerHTML = location.search</script>");
  const [dastReplayRes, setDastReplayRes] = useState<Record<string, unknown> | null>(null);
  const [falcoRule, setFalcoRule] = useState("Outbound connection from container shell");
  const [falcoRes, setFalcoRes] = useState<Record<string, unknown> | null>(null);
  const [actionMsg, setActionMsg] = useState<string | null>(null);

  useEffect(() => {
    apiFetch<Record<string, unknown>>("/integrations/webhooks").then(setWebhooks).catch(() => {});
    apiFetch<Record<string, unknown>>("/audit/verify").then(setAuditOk).catch(() => {});
    apiFetch<Record<string, unknown>>("/policies").then(setPolicy).catch(() => {});
    apiFetch<{ items: Array<Record<string, unknown>> }>("/integrations/webhooks/deliveries")
      .then((d) => setDeliveries(d.items || []))
      .catch(() => {});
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

  const toggleWebhookFlag = async (field: "auto_scan_on_webhook" | "auto_register_projects") => {
    setActionMsg(null);
    const nextCfg = { ...(webhooks || {}), [field]: !Boolean((webhooks || {})[field]) };
    try {
      const res = await apiFetch<{ config: Record<string, unknown> }>("/integrations/webhooks", {
        method: "PUT",
        body: JSON.stringify(nextCfg),
      });
      setWebhooks(res.config || nextCfg);
      setActionMsg(`Updated webhook ${field} = ${String(nextCfg[field])}`);
    } catch (e) {
      setActionMsg(e instanceof Error ? e.message : "Failed to update webhook settings (Admin required)");
    }
  };

  const testK8sAdmission = async () => {
    setActionMsg(null);
    const pid = window.localStorage.getItem("nexus_project_id") || undefined;
    try {
      const res = await apiFetch<Record<string, unknown>>("/runtime/k8s/admission", {
        method: "POST",
        body: JSON.stringify({
          apiVersion: "admission.k8s.io/v1",
          kind: "AdmissionReview",
          request: {
            uid: "ui-admission-check",
            namespace: "production",
            object: {
              metadata: {
                name: "sample-workload",
                labels: pid ? { "nexus.sentinel/project-id": pid } : {},
                annotations: k8sSeal.trim() ? { "nexus.sentinel/threatgate-seal": k8sSeal.trim() } : {},
              },
              spec: { containers: [{ name: "app", image: k8sImage }] },
            },
          },
        }),
      });
      setK8sRes(res);
    } catch (e) {
      setActionMsg(e instanceof Error ? e.message : "Kubernetes admission simulation failed");
    }
  };

  const runHarAndDomDast = async () => {
    setActionMsg(null);
    try {
      const parsedHar = JSON.parse(harText);
      const [harOut, domOut] = await Promise.all([
        apiFetch<Record<string, unknown>>("/runtime/dast/har-replay", {
          method: "POST",
          body: JSON.stringify({ har_data: parsedHar, test_secondary_headers: { "X-Role": "guest" } }),
        }),
        apiFetch<Record<string, unknown>>("/runtime/dast/dom-probe", {
          method: "POST",
          body: JSON.stringify({ inline_html: domHtml }),
        }),
      ]);
      setDastReplayRes({ har_replay: harOut, dom_probe: domOut });
    } catch (e) {
      setActionMsg(e instanceof Error ? e.message : "HAR / DOM DAST probe failed");
    }
  };

  const ingestFalcoEvent = async () => {
    setActionMsg(null);
    const pid = window.localStorage.getItem("nexus_project_id") || "default";
    try {
      const res = await apiFetch<Record<string, unknown>>("/runtime/ebpf/falco", {
        method: "POST",
        body: JSON.stringify({
          project_id: pid,
          events: [
            {
              rule: falcoRule,
              priority: "Warning",
              output_fields: {
                "proc.cmdline": "/app/api requests",
                "fd.name": "/lib/python3.12/site-packages/requests",
                "k8s.ns.name": "production",
                "k8s.pod.name": "sentinel-api",
                "k8s.pod.label.nexus.sentinel/project-id": pid,
              },
            },
          ],
        }),
      });
      setFalcoRes(res);
    } catch (e) {
      setActionMsg(e instanceof Error ? e.message : "Falco eBPF telemetry ingestion failed");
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

      <div className="mb-6 grid grid-cols-1 lg:grid-cols-2 gap-4 text-xs">
        <div className="rounded-card border border-border bg-surface p-4 space-y-2.5">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h2 className="text-sm font-semibold">Webhook Auto-Scan &amp; CLI --diff Gate</h2>
            <div className="flex gap-2">
              <button
                onClick={() => toggleWebhookFlag("auto_scan_on_webhook")}
                className="px-2.5 py-1 rounded border border-border hover:bg-surface-subtle font-mono text-[11px]"
              >
                Auto-Scan: {webhooks?.auto_scan_on_webhook !== false ? "ON" : "OFF"}
              </button>
              <button
                onClick={() => toggleWebhookFlag("auto_register_projects")}
                className="px-2.5 py-1 rounded border border-border hover:bg-surface-subtle font-mono text-[11px]"
              >
                Auto-Register: {webhooks?.auto_register_projects !== false ? "ON" : "OFF"}
              </button>
            </div>
          </div>
          <p className="text-ink-muted">
            Signed GitHub/GitLab push &amp; PR webhooks auto-discover repositories and launch incremental scans, or gate CI diffs directly:
          </p>
          <div className="rounded border border-border bg-paper p-2 font-mono text-[11px] overflow-x-auto">
            python -m nexus_cli.main scan . --diff origin/main --fail-on ACT_NOW --fail-on-gate
          </div>
          <h3 className="text-xs font-semibold pt-1">Inbound Webhook Deliveries ({deliveries.length})</h3>
          <pre className="text-[11px] font-mono bg-paper p-2 rounded border border-border overflow-x-auto max-h-36">
            {JSON.stringify(deliveries, null, 2)}
          </pre>
        </div>

        <div className="rounded-card border border-border bg-surface p-4 space-y-2.5">
          <h2 className="text-sm font-semibold">Kubernetes ValidatingAdmissionWebhook (/api/v1/runtime/k8s/admission)</h2>
          <p className="text-ink-muted">
            Enforces Policy-as-Code, OCI container vulnerability gates, active waivers, and ThreatGate Ed25519 seals at pod deploy time.
          </p>
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
            <input
              value={k8sImage}
              onChange={(e) => setK8sImage(e.target.value)}
              placeholder="Container image (e.g. nginx:1.27-alpine)"
              className="rounded border border-border bg-paper px-2.5 py-1.5 font-mono"
            />
            <input
              value={k8sSeal}
              onChange={(e) => setK8sSeal(e.target.value)}
              placeholder="ThreatGate seal annotation (optional)"
              className="rounded border border-border bg-paper px-2.5 py-1.5 font-mono"
            />
          </div>
          <button onClick={testK8sAdmission} className="px-3 py-1.5 rounded bg-primary text-primary-ink font-medium">
            Simulate K8s AdmissionReview
          </button>
          {k8sRes ? (
            <pre className="text-[11px] font-mono bg-paper p-2 rounded border border-border overflow-x-auto max-h-40">
              {JSON.stringify(k8sRes, null, 2)}
            </pre>
          ) : null}
        </div>
      </div>

      {/* Wave 6: Authenticated HAR/DOM DAST & Live Falco eBPF DaemonSet Feed */}
      <div className="mb-6 grid grid-cols-1 lg:grid-cols-2 gap-4 text-xs">
        <div className="rounded-card border border-border bg-surface p-4 space-y-2.5">
          <h2 className="text-sm font-semibold">Authenticated HAR Replay &amp; Playwright DOM DAST</h2>
          <p className="text-ink-muted">Audits HAR traces for BOLA/IDOR, BFLA, CSRF &amp; unsafe cookies alongside client-side DOM XSS sinks.</p>
          <textarea rows={3} value={harText} onChange={(e) => setHarText(e.target.value)} aria-label="HAR JSON Trace" className="w-full rounded border border-border bg-paper p-2 font-mono text-[11px]" />
          <input value={domHtml} onChange={(e) => setDomHtml(e.target.value)} placeholder="HTML / DOM snippet or URL" className="w-full rounded border border-border bg-paper px-2.5 py-1.5 font-mono text-[11px]" />
          <button onClick={runHarAndDomDast} className="px-3 py-1.5 rounded bg-primary text-primary-ink font-medium">
            Run HAR Replay &amp; DOM Probe
          </button>
          {dastReplayRes ? (
            <pre className="text-[11px] font-mono bg-paper p-2 rounded border border-border overflow-x-auto max-h-40">
              {JSON.stringify(dastReplayRes, null, 2)}
            </pre>
          ) : null}
        </div>

        <div className="rounded-card border border-border bg-surface p-4 space-y-2.5">
          <h2 className="text-sm font-semibold">Live eBPF / Falco Kubernetes Telemetry (/api/v1/runtime/ebpf/falco)</h2>
          <p className="text-ink-muted">Streams cluster syscall &amp; module-load events from Helm DaemonSet (`falco-daemonset.yaml`) into live reachability weights.</p>
          <input value={falcoRule} onChange={(e) => setFalcoRule(e.target.value)} placeholder="Falco eBPF rule alert string" className="w-full rounded border border-border bg-paper px-2.5 py-1.5 font-mono" />
          <div className="rounded border border-border bg-paper p-2 font-mono text-[11px] overflow-x-auto">
            helm upgrade --install sentinel ./deploy/helm  # deploys sentinel-ebpf-collector DaemonSet
          </div>
          <button onClick={ingestFalcoEvent} className="px-3 py-1.5 rounded bg-signal-ai text-white font-medium">
            Send Sample Falco eBPF Event
          </button>
          {falcoRes ? (
            <pre className="text-[11px] font-mono bg-paper p-2 rounded border border-border overflow-x-auto max-h-40">
              {JSON.stringify(falcoRes, null, 2)}
            </pre>
          ) : null}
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
