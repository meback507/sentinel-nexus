"use client";

import React, { useEffect, useState } from "react";
import Link from "next/link";
import { AppShell } from "@/components/AppShell";
import { AISignalBadge, ForecastBasisBadge, QuadrantBadge, SeverityBadge } from "@/components/SeverityBadge";
import { apiFetch, FindingItem } from "@/lib/api";

export default function FindingsWorkbenchPage() {
  const [projectId, setProjectId] = useState("");
  const [findings, setFindings] = useState<FindingItem[]>([]);
  const [detail, setDetail] = useState<FindingItem | null>(null);
  const [sevFilter, setSevFilter] = useState<string>("");
  const [statusFilter, setStatusFilter] = useState<string>("");
  const [query, setQuery] = useState("");
  const [codeTab, setCodeTab] = useState<"slice" | "diff" | "waf">("slice");
  const [wafFmt, setWafFmt] = useState<"modsecurity" | "nginx" | "envoy">("modsecurity");
  const [wafRule, setWafRule] = useState<{ format: string; description: string; rule_content: string } | null>(null);
  const [sliceLines, setSliceLines] = useState<Array<{ line: number; text: string; role: string }>>([]);
  const [highlightLine, setHighlightLine] = useState<number | null>(null);
  const [memories, setMemories] = useState<Array<{ id: string; kind: string; pattern_key: string; verdict_summary: string }>>([]);
  const [patches, setPatches] = useState<Array<{ id: string; unified_diff: string; explanation: string }>>([]);
  const [actionMsg, setActionMsg] = useState<string | null>(null);
  const [whyOpen, setWhyOpen] = useState(false);

  const load = (pid?: string) => {
    const activePid = pid ?? projectId;
    const params = new URLSearchParams();
    if (activePid) params.set("project_id", activePid);
    if (sevFilter) params.set("severity", sevFilter);
    if (statusFilter) params.set("status", statusFilter);
    if (query) params.set("q", query);
    apiFetch<{ items: FindingItem[] }>(`/findings?${params.toString()}`)
      .then((res) => {
        const items = res.items || [];
        setFindings(items);
        if (!detail && items.length) {
          selectFinding(items[0].id);
        }
      })
      .catch(() => {});
  };

  const selectFinding = (fid: string) => {
    setActionMsg(null);
    setWhyOpen(false);
    setHighlightLine(null);
    apiFetch<FindingItem>(`/findings/${fid}`)
      .then((full) => {
        setDetail(full);
        setPatches(full.proposed_patches || []);
        apiFetch<{ items: Array<{ id: string; kind: string; pattern_key: string; verdict_summary: string }> }>(
          `/projects/${full.project_id}/memories`
        )
          .then((m) => setMemories(m.items || []))
          .catch(() => setMemories([]));
      })
      .catch(() => {});
    apiFetch<{ lines: Array<{ line: number; text: string; role: string }> }>(`/findings/${fid}/slice`)
      .then((s) => setSliceLines(s.lines || []))
      .catch(() => setSliceLines([]));
  };

  useEffect(() => {
    const stored = window.localStorage.getItem("nexus_project_id") || "";
    setProjectId(stored);
    load(stored);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [sevFilter, statusFilter]);

  const handleTriage = async (fid: string, nextStatus: string) => {
    setActionMsg(null);
    try {
      await apiFetch(`/findings/${fid}/triage`, {
        method: "POST",
        body: JSON.stringify({ status: nextStatus, reason: `Triaged via W2 Workbench -> ${nextStatus}` }),
      });
      setActionMsg(`Updated status to '${nextStatus}' and logged feature snapshot.`);
      selectFinding(fid);
      load();
    } catch (e) {
      setActionMsg(e instanceof Error ? e.message : "Blocked by Safety Guard or RBAC");
    }
  };

  const handleProposeFix = async (fid: string) => {
    setActionMsg(null);
    try {
      const res = await apiFetch<{
        llm_provider?: string;
        patches: Array<{ id: string; unified_diff: string; explanation: string; origin?: string }>;
      }>(`/findings/${fid}/fix`, { method: "POST" });
      const list = res.patches || [];
      setPatches(list);
      setCodeTab("diff");
      if (list.length > 0) {
        const src = list[0].origin === "llm" ? `live LLM (${res.llm_provider || "configured"})` : "built-in safe synthesizer";
        setActionMsg(`Patch synthesized via ${src}. Review diff and click 'Verify & open PR'.`);
      }
    } catch (e) {
      setActionMsg(e instanceof Error ? e.message : "Could not synthesize fix");
    }
  };

  const handleApplyVerifiedFix = async (fid: string) => {
    setActionMsg(null);
    try {
      const res = await apiFetch<{ status: string; verification: { passed: boolean; details: string } }>(
        `/findings/${fid}/apply-fix`,
        { method: "POST", body: JSON.stringify({ diff_unified: patches[0]?.unified_diff, create_pr: true }) }
      );
      setActionMsg(`Verification Gate passed: ${res.verification.details}`);
      selectFinding(fid);
      load();
    } catch (e) {
      setActionMsg(e instanceof Error ? e.message : "Verification Gate blocked patch");
    }
  };

  const loadVirtualPatch = async (fid: string, fmt: "modsecurity" | "nginx" | "envoy" = wafFmt) => {
    setWafFmt(fmt);
    setCodeTab("waf");
    try {
      const res = await apiFetch<{ format: string; description: string; rule_content: string }>(
        `/findings/${fid}/virtual-patch?format=${fmt}`
      );
      setWafRule(res);
    } catch (e) {
      setActionMsg(e instanceof Error ? e.message : "Could not generate virtual patch");
    }
  };

  const handleCreateTicket = async (fid: string, provider: string) => {
    setActionMsg(null);
    try {
      const res = await apiFetch<{ key?: string; ticket_id?: string; assigned_to?: string }>(`/findings/${fid}/ticket`, {
        method: "POST",
        body: JSON.stringify({ provider }),
      });
      setActionMsg(`Ticket ${res.key || res.ticket_id} created (assigned to ${res.assigned_to || "owner"}).`);
      selectFinding(fid);
    } catch (e) {
      setActionMsg(e instanceof Error ? e.message : "Ticket creation failed");
    }
  };

  const handleIssueWaiver = async (f: FindingItem) => {
    setActionMsg(null);
    try {
      const w = await apiFetch<{ id: string; expires_at: string }>("/waivers", {
        method: "POST",
        body: JSON.stringify({
          project_id: f.project_id,
          finding_id: f.id,
          rule_id: f.rule_id,
          reason: "Temporary finding waiver from Findings Workbench",
          expires_days: 14,
        }),
      });
      setActionMsg(`Time-bound waiver ${w.id} issued (expires ${w.expires_at.slice(0, 10)}).`);
    } catch (e) {
      setActionMsg(e instanceof Error ? e.message : "Waiver creation requires SecOps/Admin permission");
    }
  };

  const snippetLines = (detail?.code_snippet || "").split("\n");

  return (
    <AppShell
      title="W2 · Finding triage workbench"
      onProjectChange={(pid) => {
        setProjectId(pid);
        setDetail(null);
        load(pid);
      }}
      onScanComplete={() => load()}
    >
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-4 h-[calc(100vh-8.5rem)]">
        {/* Pane 1: Filters & Finding List */}
        <div className="lg:col-span-4 rounded-card border border-border bg-surface flex flex-col overflow-hidden">
          <div className="p-3 border-b border-border space-y-2">
            <input
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              onKeyDown={(e) => e.key === "Enter" && load()}
              placeholder="Search CWE, file, rule, title (Enter)..."
              className="w-full rounded border border-border bg-paper px-2.5 py-1.5 text-xs"
            />
            <div className="flex gap-1.5 flex-wrap">
              {["", "CRITICAL", "HIGH", "MEDIUM", "LOW"].map((s) => (
                <button
                  key={s || "ALL"}
                  onClick={() => setSevFilter(s)}
                  className={`px-2 py-0.5 rounded text-[11px] border ${
                    sevFilter === s ? "border-primary bg-primary/10 text-primary font-medium" : "border-border text-ink-muted"
                  }`}
                >
                  {s || "All"}
                </button>
              ))}
              <select
                value={statusFilter}
                onChange={(e) => setStatusFilter(e.target.value)}
                className="ml-auto rounded border border-border bg-paper px-2 py-0.5 text-[11px]"
              >
                <option value="">Any status</option>
                <option value="open">Open</option>
                <option value="confirmed">Confirmed</option>
                <option value="false_positive">False positive</option>
                <option value="suppressed_by_model">Suppressed by model</option>
                <option value="mitigated">Mitigated</option>
              </select>
            </div>
          </div>

          <div className="flex-1 overflow-y-auto divide-y divide-border">
            {findings.map((f) => (
              <button
                key={f.id}
                onClick={() => selectFinding(f.id)}
                className={`w-full text-left px-3 py-2.5 hover:bg-surface-subtle transition-colors ${
                  detail?.id === f.id ? "bg-primary/5 border-l-[3px] border-l-primary" : ""
                }`}
              >
                <div className="flex items-center justify-between gap-2">
                  <SeverityBadge severity={f.severity} />
                  {typeof f.nexus_score?.fp_prob === "number" ? (
                    <AISignalBadge label={f.nexus_score.fp_decision === "suppress_by_model" ? "suppress" : "AI"} prob={1 - f.nexus_score.fp_prob} />
                  ) : null}
                </div>
                <div className="mt-1 text-xs font-semibold truncate">{f.title}</div>
                <div className="mt-0.5 flex items-center justify-between text-[11px] font-mono text-ink-muted">
                  <span className="truncate">
                    {f.file_path}:{f.line_start}
                  </span>
                  <span className="shrink-0 tabular-nums">{f.status}</span>
                </div>
              </button>
            ))}
            {findings.length === 0 ? <div className="p-6 text-center text-xs text-ink-muted">No matching findings.</div> : null}
          </div>
        </div>

        {/* Pane 2: Code + Evidence & Fix Diff */}
        <div className="lg:col-span-5 rounded-card border border-border bg-surface flex flex-col overflow-hidden">
          {detail ? (
            <>
              <div className="px-4 py-2.5 border-b border-border flex items-center justify-between">
                <div className="font-mono text-xs truncate">
                  {detail.file_path}:{detail.line_start}–{detail.line_end}
                </div>
                <div className="flex items-center gap-1">
                  <button
                    onClick={() => setCodeTab("slice")}
                    className={`px-2 py-0.5 rounded text-xs ${
                      codeTab === "slice" ? "bg-primary text-primary-ink" : "border border-border text-ink-muted"
                    }`}
                  >
                    Slice
                  </button>
                  <button
                    onClick={() => setCodeTab("diff")}
                    className={`px-2 py-0.5 rounded text-xs ${
                      codeTab === "diff" ? "bg-primary text-primary-ink" : "border border-border text-ink-muted"
                    }`}
                  >
                    Diff of fix
                  </button>
                  <button
                    onClick={() => loadVirtualPatch(detail.id, wafFmt)}
                    className={`px-2 py-0.5 rounded text-xs ${
                      codeTab === "waf" ? "bg-primary text-primary-ink" : "border border-border text-ink-muted"
                    }`}
                  >
                    WAF virtual patch
                  </button>
                </div>
              </div>

              <div className="flex-1 overflow-y-auto p-4 space-y-4">
                {codeTab === "waf" ? (
                  <div className="space-y-3">
                    <div className="flex items-center justify-between">
                      <span className="text-xs text-ink-muted">{wafRule?.description || "Defensive WAF filter rule"}</span>
                      <div className="flex gap-1">
                        {(["modsecurity", "nginx", "envoy"] as const).map((fmt) => (
                          <button
                            key={fmt}
                            onClick={() => loadVirtualPatch(detail.id, fmt)}
                            className={`px-2 py-0.5 rounded border text-[10px] font-mono uppercase ${
                              wafFmt === fmt ? "border-primary bg-primary/10 text-primary font-semibold" : "border-border text-ink-muted"
                            }`}
                          >
                            {fmt}
                          </button>
                        ))}
                      </div>
                    </div>
                    <pre className="border border-border bg-paper p-3 text-xs font-mono overflow-x-auto">
                      {wafRule?.rule_content || "Loading virtual patch rule..."}
                    </pre>
                  </div>
                ) : codeTab === "slice" ? (
                  <div className="border border-border bg-paper font-mono text-xs overflow-x-auto">
                    {(sliceLines.length > 0
                      ? sliceLines
                      : snippetLines.map((text, idx) => ({
                          line: (detail.line_start || 1) + idx,
                          text,
                          role: (detail.line_start || 1) + idx === detail.line_start ? "sink" : "context",
                        }))
                    ).map((item) => {
                      const roleColor =
                        item.role === "sink"
                          ? "bg-sev-critical/10 border-l-2 border-l-sev-critical"
                          : item.role === "sanitizer"
                          ? "bg-primary/10 border-l-2 border-l-primary"
                          : item.role === "source" || item.role === "flow"
                          ? "bg-signal-ai/10 border-l-2 border-l-signal-ai"
                          : "";
                      const isHilite = highlightLine === item.line ? "ring-1 ring-primary bg-primary/15" : "";
                      return (
                        <div key={item.line} className={`flex items-center px-2 py-0.5 hover:bg-surface-subtle ${roleColor} ${isHilite}`}>
                          <span className="w-8 shrink-0 text-ink-muted select-none tabular-nums">{item.line}</span>
                          <span className="whitespace-pre flex-1">{item.text || " "}</span>
                          {item.role !== "context" ? (
                            <span className="ml-2 shrink-0 text-[10px] px-1.5 rounded border border-border text-ink-muted">
                              ← {item.role}
                            </span>
                          ) : null}
                        </div>
                      );
                    })}
                  </div>
                ) : patches.length > 0 ? (
                  patches.map((p) => (
                    <div key={p.id} className="space-y-2">
                      <div className="text-xs text-ink-muted">{p.explanation}</div>
                      <pre className="border border-border bg-paper p-3 text-xs font-mono overflow-x-auto">{p.unified_diff}</pre>
                    </div>
                  ))
                ) : (
                  <div className="py-8 text-center text-xs text-ink-muted">
                    Click &ldquo;Propose fix&rdquo; on the right to synthesize a verified remediation diff.
                  </div>
                )}

                <div className="pt-2 border-t border-border flex items-center justify-between text-xs">
                  <span className="text-ink-muted">
                    Sibling code variants: <strong className="text-ink tabular-nums">{detail.variants?.length ?? 0}</strong>
                  </span>
                  <Link href="/variants" className="text-primary font-medium hover:underline">
                    Open Variant Map ▸
                  </Link>
                </div>
              </div>
            </>
          ) : (
            <div className="flex-1 flex items-center justify-center text-xs text-ink-muted">
              Select a finding on the left to inspect code evidence.
            </div>
          )}
        </div>

        {/* Pane 3: Decision & Remediation Panel */}
        <div className="lg:col-span-3 rounded-card border border-border bg-surface p-4 overflow-y-auto space-y-4">
          {detail ? (
            <>
              <div>
                <div className="flex items-center justify-between gap-2 mb-1">
                  <span className="text-lg font-semibold tabular-nums">
                    Risk {(detail.composite_risk_score || 0).toFixed(0)}
                  </span>
                  <QuadrantBadge quadrant={detail.quadrant} />
                </div>
                <div className="flex items-center gap-2 text-xs text-ink-muted">
                  <span>90d Forecast: {((detail.nexus_score?.breach_prob ?? detail.epss_score ?? 0) * 100).toFixed(1)}%</span>
                  <ForecastBasisBadge basis={detail.nexus_score?.forecast_basis} />
                </div>
              </div>

              <div className="rounded border border-signal-ai/40 bg-signal-ai/5 p-3 space-y-1.5 text-xs">
                <AISignalBadge label="AI verdict" prob={1 - (detail.nexus_score?.fp_prob ?? 0.5)} />
                <p className="text-ink">{detail.ai_confidence_rationale || detail.description || "Prior rule match awaiting triage."}</p>
                <button onClick={() => setWhyOpen(!whyOpen)} className="text-[11px] text-primary hover:underline">
                  {whyOpen ? "Hide feature factors" : "Why not false positive?"}
                </button>
                {whyOpen ? (
                  <pre className="text-[10px] font-mono bg-paper p-2 rounded border border-border overflow-x-auto">
                    {JSON.stringify(detail.nexus_score?.fp_explanation_json || {}, null, 2)}
                  </pre>
                ) : null}
              </div>

              {actionMsg ? (
                <div role="status" className="rounded border border-primary/40 bg-primary/10 px-2.5 py-2 text-xs text-primary">
                  {actionMsg}
                </div>
              ) : null}

              <div className="space-y-2 text-xs">
                <div className="grid grid-cols-2 gap-2">
                  <button onClick={() => handleTriage(detail.id, "confirmed")} className="px-2.5 py-1.5 rounded bg-primary text-primary-ink font-medium">
                    Confirm
                  </button>
                  <button onClick={() => handleTriage(detail.id, "false_positive")} className="px-2.5 py-1.5 rounded border border-border hover:bg-surface-subtle">
                    False pos.
                  </button>
                </div>
                <div className="grid grid-cols-2 gap-2">
                  <button onClick={() => handleTriage(detail.id, "accepted")} className="px-2.5 py-1.5 rounded border border-border hover:bg-surface-subtle">
                    Accept risk
                  </button>
                  <button onClick={() => handleIssueWaiver(detail)} className="px-2.5 py-1.5 rounded border border-border hover:bg-surface-subtle">
                    Waive (14d)
                  </button>
                </div>
                <button
                  onClick={() => handleProposeFix(detail.id)}
                  className="w-full px-2.5 py-1.5 rounded border border-signal-ai/40 bg-signal-ai/10 text-signal-ai font-medium"
                >
                  Propose fix
                </button>
                {patches.length > 0 ? (
                  <button
                    onClick={() => handleApplyVerifiedFix(detail.id)}
                    className="w-full px-2.5 py-1.5 rounded bg-primary text-primary-ink font-medium"
                  >
                    Verify & open PR
                  </button>
                ) : null}
                <div className="grid grid-cols-2 gap-2 pt-2 border-t border-border">
                  <button onClick={() => handleCreateTicket(detail.id, "jira")} className="px-2 py-1 rounded border border-border text-[11px] hover:bg-surface-subtle">
                    Jira {detail.jira_key ? `(${detail.jira_key})` : ""}
                  </button>
                  <button onClick={() => handleCreateTicket(detail.id, "zammad")} className="px-2 py-1 rounded border border-border text-[11px] hover:bg-surface-subtle">
                    Zammad {detail.zammad_id ? `(${detail.zammad_id})` : ""}
                  </button>
                </div>

                {detail.triage_events && detail.triage_events.length > 0 ? (
                  <div className="pt-2 border-t border-border space-y-1">
                    <div className="text-[11px] font-semibold text-ink-muted">Clickable Evidence & Triage Trail</div>
                    {detail.triage_events.slice(0, 4).map((te) => (
                      <div key={te.id} className="rounded bg-paper border border-border px-2 py-1 text-[11px]">
                        <div className="font-mono text-ink-muted">{te.actor_type}:{te.actor_id} → {te.new_status}</div>
                        {Array.isArray(te.evidence) && te.evidence.length > 0 ? (
                          <div className="flex flex-wrap gap-1 mt-1">
                            {te.evidence.map((ev, i) => (
                              <button
                                key={i}
                                onClick={() => {
                                  setCodeTab("slice");
                                  setHighlightLine(ev.line);
                                }}
                                className="text-[10px] font-mono px-1 rounded bg-signal-ai/10 text-signal-ai hover:underline"
                              >
                                L{ev.line}
                              </button>
                            ))}
                          </div>
                        ) : null}
                      </div>
                    ))}
                  </div>
                ) : null}

                {memories.length > 0 ? (
                  <div className="pt-2 border-t border-border space-y-1">
                    <div className="text-[11px] font-semibold text-ink-muted">Project Memories ({memories.length})</div>
                    {memories.slice(0, 3).map((mem) => (
                      <div key={mem.id} className="rounded bg-paper border border-border px-2 py-1 text-[10px] font-mono">
                        <span className="text-primary">{mem.kind}</span> · {mem.pattern_key}
                      </div>
                    ))}
                  </div>
                ) : null}
              </div>
            </>
          ) : null}
        </div>
      </div>
    </AppShell>
  );
}
