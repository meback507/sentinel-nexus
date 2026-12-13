"use client";

import React, { useEffect, useState } from "react";
import { AppShell } from "@/components/AppShell";
import { apiFetch } from "@/lib/api";

interface ScorecardData {
  project_id: string;
  grade: string;
  security_score: number;
  total_findings: number;
  mitigated_count: number;
  auto_fixed_count: number;
  auto_fix_velocity_pct: number;
  prevented_critical_high: number;
  mttr_hours: number;
  sla_compliance_pct: number;
  overdue_open_count: number;
  coaching_lessons: Array<{ cwe: string; open_count: number; lesson_title: string; guidance: string }>;
}

export default function ScorecardPage() {
  const [data, setData] = useState<ScorecardData | null>(null);

  const load = (pid?: string) => {
    const active = pid ?? (window.localStorage.getItem("nexus_project_id") || "");
    const qs = active ? `?project_id=${active}` : "";
    apiFetch<ScorecardData>(`/scorecard${qs}`).then(setData).catch(() => {});
  };

  useEffect(() => {
    load();
  }, []);

  return (
    <AppShell
      title="Developer Security Scorecard & Coaching"
      onProjectChange={(pid) => load(pid)}
      onScanComplete={() => load()}
    >
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-4 mb-6">
        <div className="rounded-card border border-border bg-surface p-4">
          <div className="text-xs text-ink-muted">Engineering Security Grade</div>
          <div className="mt-1 flex items-baseline gap-2">
            <span className="text-3xl font-bold text-primary">{data?.grade || "—"}</span>
            <span className="text-xs font-mono text-ink-muted">{data?.security_score ?? 0}/100</span>
          </div>
        </div>
        <div className="rounded-card border border-border bg-surface p-4">
          <div className="text-xs text-ink-muted">Mean Time to Remediate (MTTR)</div>
          <div className="mt-1 text-2xl font-semibold tabular-nums">{data?.mttr_hours ?? 0}h</div>
        </div>
        <div className="rounded-card border border-border bg-surface p-4">
          <div className="text-xs text-ink-muted">Auto-Fixed Velocity</div>
          <div className="mt-1 text-2xl font-semibold tabular-nums">{data?.auto_fix_velocity_pct ?? 0}%</div>
          <div className="text-[11px] text-ink-muted">{data?.auto_fixed_count ?? 0} verified PR patches</div>
        </div>
        <div className="rounded-card border border-border bg-surface p-4">
          <div className="text-xs text-ink-muted">Prevented Crit/High Flaws</div>
          <div className="mt-1 text-2xl font-semibold text-signal-ai tabular-nums">{data?.prevented_critical_high ?? 0}</div>
        </div>
        <div className="rounded-card border border-border bg-surface p-4">
          <div className="text-xs text-ink-muted">SLA Adherence</div>
          <div className="mt-1 text-2xl font-semibold tabular-nums">{data?.sla_compliance_pct ?? 100}%</div>
          <div className="text-[11px] text-ink-muted">{data?.overdue_open_count ?? 0} overdue items</div>
        </div>
      </div>

      <div className="rounded-card border border-border bg-surface p-4 space-y-3">
        <h2 className="text-sm font-semibold">Contextual Secure Coding Micro-Lessons (Based on Open Findings)</h2>
        <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
          {(data?.coaching_lessons || []).map((lesson) => (
            <div key={lesson.cwe} className="rounded border border-border bg-paper p-3 text-xs space-y-1">
              <div className="flex items-center justify-between">
                <span className="font-semibold text-ink">{lesson.lesson_title}</span>
                <span className="font-mono text-[11px] px-1.5 py-0.5 rounded border border-border text-ink-muted">
                  {lesson.cwe} · {lesson.open_count} open
                </span>
              </div>
              <p className="text-ink-muted">{lesson.guidance}</p>
            </div>
          ))}
          {(data?.coaching_lessons || []).length === 0 ? (
            <div className="text-xs text-ink-muted py-4">Zero open CWE lessons required for this workspace.</div>
          ) : null}
        </div>
      </div>
    </AppShell>
  );
}
