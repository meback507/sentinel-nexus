"use client";

import React, { useEffect, useState } from "react";
import Link from "next/link";
import { AppShell } from "@/components/AppShell";
import { apiFetch, FindingItem } from "@/lib/api";

interface ModelEntry {
  id: string;
  name: string;
  version: string;
  active: boolean;
  metrics: Record<string, number>;
}

interface ReliabilityBin {
  bin_mid: number;
  avg_pred: number;
  empirical: number;
  count: number;
}

export default function ModelsAdminPage() {
  const [models, setModels] = useState<ModelEntry[]>([]);
  const [shadowCount, setShadowCount] = useState<number>(0);
  const [reliabilityBins, setReliabilityBins] = useState<ReliabilityBin[]>([]);
  const [auditSample, setAuditSample] = useState<{ total_suppressed: number; sampled_count: number; items?: FindingItem[] } | null>(null);
  const [retrainSched, setRetrainSched] = useState<{ enabled: boolean; interval_hours: number; next_run?: string | null; last_run?: string | null } | null>(null);
  const [retrainHours, setRetrainHours] = useState("24");
  const [mlflowStatus, setMlflowStatus] = useState<{ mlflow_tracking_uri?: string; s3_endpoint?: string; remote_s3_artifacts?: number; embedding_adapter?: { version?: string; active?: boolean } | null } | null>(null);
  const [actionMsg, setActionMsg] = useState<string | null>(null);

  const load = () => {
    apiFetch<{ registered: ModelEntry[]; in_memory: ModelEntry[] }>("/models")
      .then((res) => setModels(res.registered?.length ? res.registered : res.in_memory || []))
      .catch(() => {});
    apiFetch<{ total_shadow_predictions: number }>("/models/shadow-stats")
      .then((res) => setShadowCount(res.total_shadow_predictions || 0))
      .catch(() => {});
    apiFetch<{ metrics: { reliability_bins?: ReliabilityBin[] } }>("/models/fp_classifier/metrics")
      .then((res) => setReliabilityBins(res.metrics?.reliability_bins || []))
      .catch(() => {});
    apiFetch<{ total_suppressed: number; sampled_count: number; items?: FindingItem[] }>("/models/audit-sample")
      .then(setAuditSample)
      .catch(() => {});
    apiFetch<{ enabled: boolean; interval_hours: number; next_run?: string | null; last_run?: string | null }>("/models/retrain/schedule")
      .then((s) => {
        setRetrainSched(s);
        setRetrainHours(String(s.interval_hours || 24));
      })
      .catch(() => {});
    apiFetch<{ mlflow_tracking_uri?: string; s3_endpoint?: string; remote_s3_artifacts?: number; embedding_adapter?: { version?: string; active?: boolean } | null }>("/models/mlflow-status")
      .then(setMlflowStatus)
      .catch(() => {});
  };

  useEffect(() => {
    load();
  }, []);

  const retrain = async () => {
    setActionMsg(null);
    const res = await apiFetch<Record<string, unknown>>("/models/retrain", { method: "POST" });
    setActionMsg(JSON.stringify(res, null, 2));
    load();
  };

  const syncIntel = async () => {
    setActionMsg(null);
    const res = await apiFetch<Record<string, unknown>>("/models/intel-sync", { method: "POST" });
    setActionMsg(JSON.stringify(res, null, 2));
  };

  const promote = async (name: string, version: string) => {
    try {
      await apiFetch(`/models/${name}/${version}/promote`, { method: "POST" });
      setActionMsg(`Promoted ${name}:${version} to active inference.`);
      load();
    } catch (e) {
      setActionMsg(e instanceof Error ? e.message : "Promotion blocked by Diagram 06 safety gates");
    }
  };

  const rollback = async (name: string, version: string) => {
    try {
      await apiFetch(`/models/${name}/${version}/rollback`, { method: "POST" });
      setActionMsg(`Rolled back active model to ${name}:${version}.`);
      load();
    } catch (e) {
      setActionMsg(e instanceof Error ? e.message : "Rollback failed");
    }
  };

  const saveRetrainSchedule = async (enabled: boolean) => {
    setActionMsg(null);
    try {
      const res = await apiFetch<{ enabled: boolean; interval_hours: number; next_run?: string | null }>("/models/retrain/schedule", {
        method: "PUT",
        body: JSON.stringify({ enabled, interval_hours: Number(retrainHours) || 24 }),
      });
      setRetrainSched(res);
      setActionMsg(`Auto-retrain schedule ${res.enabled ? `enabled (every ${res.interval_hours}h)` : "paused"}.`);
    } catch (e) {
      setActionMsg(e instanceof Error ? e.message : "Could not update auto-retrain schedule");
    }
  };

  return (
    <AppShell title="W8 · Model registry, shadow scoring & drift governance">
      <div className="mb-4 flex flex-wrap items-center justify-between gap-3">
        <div className="text-xs text-ink-muted">
          Diagram 06 Promotion Gate: ECE ≤ 0.05 · Suppressed TP ≤ 1% · Shadow samples ≥ 500 · AUC-PR ≥ active.
          <span className="ml-2 font-mono text-ink">Shadow logs: {shadowCount}</span>
        </div>
        <div className="flex gap-2">
          <button onClick={syncIntel} className="px-3 py-1.5 rounded border border-border text-xs font-medium hover:bg-surface-subtle">
            Sync threat intel (D5)
          </button>
          <button onClick={retrain} className="px-3 py-1.5 rounded bg-primary text-primary-ink text-xs font-medium">
            Run 4 ML jobs (FP + Forecast + Variant + Embedding)
          </button>
        </div>
      </div>

      {/* MLflow + MinIO Sync Status & Auto-Retrain Scheduler */}
      <div className="mb-4 grid grid-cols-1 lg:grid-cols-2 gap-4 text-xs">
        <div className="rounded-card border border-border bg-surface p-3.5 space-y-1.5">
          <div className="flex items-center justify-between">
            <span className="font-semibold">MLflow + MinIO Artifact Sync (Diagram 06)</span>
            <span className="font-mono text-ink-muted">S3 synced: {mlflowStatus?.remote_s3_artifacts ?? 0}</span>
          </div>
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-2 font-mono text-[11px] text-ink-muted">
            <div className="truncate">MLflow: {mlflowStatus?.mlflow_tracking_uri || "local artifact mode"}</div>
            <div className="truncate">MinIO/S3: {mlflowStatus?.s3_endpoint || "local fallback"}</div>
          </div>
          <div className="text-[11px] text-ink-muted">
            Embedding fine-tune adapter:{" "}
            <span className="font-mono text-ink">{mlflowStatus?.embedding_adapter?.version || "awaiting >=10 labeled variants"}</span>
          </div>
        </div>

        <div className="rounded-card border border-border bg-surface p-3.5 flex flex-wrap items-center justify-between gap-3">
          <div>
            <div className="font-semibold">Scheduled Auto-Retrain</div>
            <div className="text-[11px] text-ink-muted font-mono">
              Status: {retrainSched?.enabled ? `ACTIVE (${retrainSched.interval_hours}h)` : "PAUSED"}
              {retrainSched?.next_run ? ` · Next: ${retrainSched.next_run.slice(0, 16)}` : ""}
            </div>
          </div>
          <div className="flex items-center gap-2">
            <input
              type="number"
              min="1"
              max="720"
              aria-label="Auto-retrain interval hours"
              value={retrainHours}
              onChange={(e) => setRetrainHours(e.target.value)}
              className="w-16 rounded border border-border bg-paper px-2 py-1 font-mono"
            />
            <span className="text-ink-muted">h</span>
            <button
              onClick={() => saveRetrainSchedule(!retrainSched?.enabled)}
              className={`px-3 py-1.5 rounded text-xs font-medium ${
                retrainSched?.enabled ? "border border-border hover:bg-surface-subtle" : "bg-primary text-primary-ink"
              }`}
            >
              {retrainSched?.enabled ? "Pause Schedule" : "Enable Auto-Retrain"}
            </button>
          </div>
        </div>
      </div>

      {actionMsg ? (
        <pre className="mb-4 rounded-card border border-border bg-surface p-3 text-xs font-mono overflow-x-auto">{actionMsg}</pre>
      ) : null}

      <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
        {models.map((m) => (
          <div key={m.id} className="rounded-card border border-border bg-surface p-4 space-y-2">
            <div className="flex items-center justify-between">
              <div className="font-semibold text-sm">
                {m.name} <span className="font-mono text-xs text-ink-muted">{m.version}</span>
              </div>
              <span
                className={`px-2 py-0.5 rounded text-[11px] font-mono ${
                  m.active ? "bg-primary/10 text-primary" : "bg-surface-subtle text-ink-muted"
                }`}
              >
                {m.active ? "ACTIVE" : "SHADOW"}
              </span>
            </div>
            <div className="grid grid-cols-3 gap-2 text-xs font-mono text-ink-muted tabular-nums">
              <div>AUC-PR: {m.metrics?.auc_pr ?? "—"}</div>
              <div>ECE: {m.metrics?.ece ?? "—"}</div>
              <div>PSI: {m.metrics?.psi ?? "—"}</div>
            </div>
            <div className="flex gap-2">
              {!m.active ? (
                <button onClick={() => promote(m.name, m.version)} className="px-2.5 py-1 rounded border border-border text-xs hover:bg-surface-subtle">
                  Evaluate promotion gate
                </button>
              ) : (
                <span className="text-[11px] font-mono text-primary">Serving live shadow/active traffic</span>
              )}
              <button onClick={() => rollback(m.name, m.version)} className="px-2.5 py-1 rounded border border-border text-xs text-ink-muted hover:bg-surface-subtle">
                Activate / Rollback
              </button>
            </div>
          </div>
        ))}
        {models.length === 0 ? (
          <div className="rounded-card border border-border bg-surface p-6 text-xs text-ink-muted">
            Prior model active (`fp-prior-v0.1`). Shadow candidates register automatically once ≥300 human labels exist.
          </div>
        ) : null}
      </div>

      {/* Reliability Calibration Curve & 5% Suppression Audit Sample */}
      <div className="mt-6 grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="rounded-card border border-border bg-surface p-4">
          <h2 className="text-sm font-semibold mb-1">Isotonic Reliability Calibration Curve</h2>
          <p className="text-xs text-ink-muted mb-3">Predicted P(FP) vs. observed false-positive empirical rate across 10 bins</p>
          <svg viewBox="0 0 320 150" className="w-full h-40">
            <line x1="30" y1="130" x2="290" y2="15" stroke="var(--border)" strokeDasharray="4 4" strokeWidth="1.5" />
            {reliabilityBins.length > 0 ? (
              <polyline
                fill="none"
                stroke="var(--primary)"
                strokeWidth="2.5"
                points={reliabilityBins
                  .map((b, i) => {
                    const x = 30 + (i / Math.max(1, reliabilityBins.length - 1)) * 260;
                    const y = 130 - b.empirical * 115;
                    return `${x},${y}`;
                  })
                  .join(" ")}
              />
            ) : null}
            {reliabilityBins.map((b, i) => {
              const x = 30 + (i / Math.max(1, reliabilityBins.length - 1)) * 260;
              const y = 130 - b.empirical * 115;
              return <circle key={b.bin_mid} cx={x} cy={y} r="3.5" fill="var(--signal-ai)" />;
            })}
            <text x="160" y="146" textAnchor="middle" className="text-[10px] font-mono fill-[var(--ink-muted)]">
              Predicted P(False Positive) [0.0 → 1.0]
            </text>
          </svg>
        </div>

        <div className="rounded-card border border-border bg-surface p-4 space-y-3">
          <div className="flex items-center justify-between">
            <h2 className="text-sm font-semibold">5% Suppression Audit Sample</h2>
            <span className="text-xs font-mono text-ink-muted">
              {auditSample?.sampled_count ?? 0} of {auditSample?.total_suppressed ?? 0} suppressed
            </span>
          </div>
          <p className="text-xs text-ink-muted">Reversible quality-control audit sampling suppressed findings for human verification.</p>
          <div className="space-y-2 max-h-40 overflow-y-auto">
            {(auditSample?.items || []).map((item) => (
              <div key={item.id} className="flex items-center justify-between rounded border border-border bg-paper px-2.5 py-1.5 text-xs">
                <div className="truncate pr-2">
                  <span className="font-mono text-ink-muted mr-1.5">{item.file_path}:{item.line_start}</span>
                  <span>{item.title}</span>
                </div>
                <Link href="/findings" className="text-primary font-medium shrink-0 hover:underline">
                  Audit ▸
                </Link>
              </div>
            ))}
            {(auditSample?.items || []).length === 0 ? (
              <div className="text-xs text-ink-muted">No suppressed findings sampled in this cycle.</div>
            ) : null}
          </div>
        </div>
      </div>
    </AppShell>
  );
}
