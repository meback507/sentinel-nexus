"use client";

import React, { useEffect, useState } from "react";
import { AppShell } from "@/components/AppShell";
import { AISignalBadge, QuadrantBadge, SeverityBadge } from "@/components/SeverityBadge";
import { apiFetch, FindingItem } from "@/lib/api";

export default function ReviewQueuePage() {
  const [items, setItems] = useState<FindingItem[]>([]);
  const [idx, setIdx] = useState(0);
  const [showExplain, setShowExplain] = useState(false);
  const [msg, setMsg] = useState<string | null>(null);

  const load = () => {
    const pid = window.localStorage.getItem("nexus_project_id") || "";
    const q = pid ? `/findings?project_id=${pid}&limit=200` : "/findings?limit=200";
    apiFetch<{ items: FindingItem[] }>(q)
      .then((res) => {
        const queued = (res.items || [])
          .filter((f) => f.status === "open" || f.status === "in_triage")
          .sort((a, b) => {
            const uA = (a.composite_risk_score || 50) * (1 - Math.abs((a.nexus_score?.fp_prob ?? 0.5) - 0.5));
            const uB = (b.composite_risk_score || 50) * (1 - Math.abs((b.nexus_score?.fp_prob ?? 0.5) - 0.5));
            return uB - uA;
          });
        setItems(queued);
        setIdx(0);
      })
      .catch(() => {});
  };

  useEffect(() => {
    load();
  }, []);

  const current = items[idx] || null;

  const decide = async (fid: string, nextStatus: string) => {
    setMsg(null);
    try {
      await apiFetch(`/findings/${fid}/triage`, {
        method: "POST",
        body: JSON.stringify({ status: nextStatus, reason: `W6 Review Queue verdict: ${nextStatus}` }),
      });
      setMsg(`Recorded human label '${nextStatus}' -> feature snapshot saved for Diagram 06 training.`);
      load();
    } catch (e) {
      setMsg(e instanceof Error ? e.message : "Failed to label finding (check Safety Guard)");
    }
  };

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (!current) return;
      const tag = (e.target as HTMLElement)?.tagName;
      if (tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT") return;
      const k = e.key.toLowerCase();
      if (k === "t") {
        e.preventDefault();
        decide(current.id, "confirmed");
      } else if (k === "f") {
        e.preventDefault();
        decide(current.id, "false_positive");
      } else if (k === "s") {
        e.preventDefault();
        setIdx((prev) => (prev + 1 < items.length ? prev + 1 : 0));
      } else if (k === "e") {
        e.preventDefault();
        setShowExplain((prev) => !prev);
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [current, items.length]);

  return (
    <AppShell title="W6 · Human review queue (active learning)">
      {msg ? (
        <div role="status" className="mb-4 rounded-card border border-primary/40 bg-primary/10 px-4 py-2 text-xs text-primary">
          {msg}
        </div>
      ) : null}

      {current ? (
        <div className="max-w-4xl space-y-4">
          <div className="flex items-center justify-between text-xs text-ink-muted">
            <span>
              Card <strong className="text-ink tabular-nums">{idx + 1}</strong> of{" "}
              <strong className="text-ink tabular-nums">{items.length}</strong> ordered by uncertainty × risk
            </span>
            <span className="font-mono">Shortcuts: [T] True pos · [F] False pos · [S] Skip · [E] Explain</span>
          </div>

          <div className="rounded-card border border-border bg-surface p-5 space-y-4">
            <div className="flex items-start justify-between gap-4">
              <div>
                <div className="flex items-center gap-2 mb-1.5">
                  <SeverityBadge severity={current.severity} />
                  <QuadrantBadge quadrant={current.quadrant} />
                  <AISignalBadge label="FP prob" prob={current.nexus_score?.fp_prob ?? 0.5} />
                </div>
                <h2 className="text-base font-semibold">{current.title}</h2>
                <div className="text-xs font-mono text-ink-muted mt-0.5">
                  {current.file_path}:{current.line_start} · Risk {(current.composite_risk_score || 0).toFixed(1)}
                </div>
              </div>
              <div className="flex gap-2 shrink-0 text-xs">
                <button
                  onClick={() => decide(current.id, "confirmed")}
                  className="px-3 py-1.5 rounded bg-primary text-primary-ink font-medium"
                >
                  True positive (T)
                </button>
                <button
                  onClick={() => decide(current.id, "false_positive")}
                  className="px-3 py-1.5 rounded border border-border hover:bg-surface-subtle"
                >
                  False positive (F)
                </button>
                <button
                  onClick={() => setIdx((prev) => (prev + 1 < items.length ? prev + 1 : 0))}
                  className="px-2.5 py-1.5 rounded border border-border text-ink-muted hover:bg-surface-subtle"
                >
                  Skip (S)
                </button>
              </div>
            </div>

            <pre className="border border-border bg-paper p-3 text-xs font-mono overflow-x-auto">
              {current.code_snippet || "(no code snippet)"}
            </pre>

            {showExplain || current.ai_confidence_rationale ? (
              <div className="rounded border border-signal-ai/30 bg-signal-ai/5 p-3 text-xs">
                <div className="font-semibold text-signal-ai mb-1">AI rationale & uncertainty factors</div>
                <p>{current.ai_confidence_rationale || current.description || "Awaiting reviewer ground-truth label."}</p>
              </div>
            ) : null}
          </div>
        </div>
      ) : (
        <div className="rounded-card border border-border bg-surface p-8 text-center text-xs text-ink-muted">
          Review queue is empty. Run a scan or switch project to inspect findings.
        </div>
      )}
    </AppShell>
  );
}
