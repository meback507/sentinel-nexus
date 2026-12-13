"use client";

import React, { useEffect, useState } from "react";
import { AppShell } from "@/components/AppShell";
import { VariantMapGraph, VariantNode } from "@/components/VariantMapGraph";
import { apiFetch, FindingItem } from "@/lib/api";

export default function VariantMapPage() {
  const [findings, setFindings] = useState<FindingItem[]>([]);
  const [selectedFinding, setSelectedFinding] = useState<FindingItem | null>(null);
  const [variants, setVariants] = useState<VariantNode[]>([]);
  const [selectedVariant, setSelectedVariant] = useState<VariantNode | null>(null);
  const [threshold, setThreshold] = useState<number>(0.65);
  const [wsPath, setWsPath] = useState<string>(".");
  const [statusMsg, setStatusMsg] = useState<string | null>(null);

  useEffect(() => {
    const pid = window.localStorage.getItem("nexus_project_id") || "";
    const q = pid ? `/findings?project_id=${pid}&limit=50` : "/findings?limit=50";
    apiFetch<{ items: FindingItem[] }>(q)
      .then((res) => {
        const items = res.items || [];
        setFindings(items);
        if (items.length) setSelectedFinding(items[0]);
      })
      .catch(() => {});
  }, []);

  const loadVariants = (fid: string) => {
    apiFetch<{ variants: VariantNode[] }>(`/variants/${fid}`)
      .then((res) => setVariants(res.variants || []))
      .catch(() => setVariants([]));
  };

  useEffect(() => {
    if (selectedFinding) loadVariants(selectedFinding.id);
  }, [selectedFinding]);

  const runSearch = async () => {
    if (!selectedFinding) return;
    setStatusMsg("Searching T1 structural, T2 semantic flow, and T3 embeddings...");
    try {
      const res = await apiFetch<{ saved: VariantNode[] }>("/variants/search", {
        method: "POST",
        body: JSON.stringify({ finding_id: selectedFinding.id, workspace_path: wsPath || undefined }),
      });
      setVariants(res.saved || []);
      setStatusMsg(`Discovered ${res.saved?.length ?? 0} candidate variants.`);
    } catch (e) {
      setStatusMsg(e instanceof Error ? e.message : "Variant search failed (provide local workspace path).");
    }
  };

  const confirmAndInduce = async (variantId: string, induceRule: boolean) => {
    setStatusMsg(null);
    try {
      const res = await apiFetch<{ confirmed: boolean; induced_rule?: { name: string } }>(
        `/variants/${variantId}/confirm`,
        { method: "POST", body: JSON.stringify({ confirmed: true, induce_rule: induceRule }) }
      );
      setStatusMsg(
        res.induced_rule
          ? `Confirmed variant & synthesized candidate rule '${res.induced_rule.name}'.`
          : "Variant confirmed and indexed."
      );
      if (selectedFinding) loadVariants(selectedFinding.id);
    } catch (e) {
      setStatusMsg(e instanceof Error ? e.message : "Failed to confirm variant");
    }
  };

  const rejectVariant = async (variantId: string) => {
    setStatusMsg(null);
    try {
      await apiFetch(`/variants/${variantId}/reject`, { method: "POST" });
      setStatusMsg("Variant marked false positive (rejected) and feedback recorded.");
      if (selectedFinding) loadVariants(selectedFinding.id);
    } catch (e) {
      setStatusMsg(e instanceof Error ? e.message : "Failed to reject variant");
    }
  };

  const makeRuleFromSeed = async () => {
    if (!selectedFinding) return;
    try {
      const res = await apiFetch<{ saved_rule: { name: string } }>("/rules/induce", {
        method: "POST",
        body: JSON.stringify({ finding_id: selectedFinding.id, use_llm: false }),
      });
      setStatusMsg(`Synthesized draft learned rule '${res.saved_rule.name}' -> check Rule Studio.`);
    } catch (e) {
      setStatusMsg(e instanceof Error ? e.message : "Rule induction failed");
    }
  };

  const filteredVariants = variants.filter((v) => v.similarity >= threshold);

  return (
    <AppShell title="W3 · Variant Map & Rule Induction">
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        {/* Left: Seed Finding & Controls */}
        <div className="lg:col-span-4 rounded-card border border-border bg-surface p-4 space-y-4">
          <div>
            <label className="text-xs font-semibold block mb-1">Source confirmed finding</label>
            <select
              value={selectedFinding?.id || ""}
              onChange={(e) => setSelectedFinding(findings.find((f) => f.id === e.target.value) || null)}
              className="w-full rounded border border-border bg-paper px-2.5 py-1.5 text-xs"
            >
              {findings.map((f) => (
                <option key={f.id} value={f.id}>
                  [{f.severity}] {f.title} ({f.file_path})
                </option>
              ))}
            </select>
          </div>

          <div>
            <label className="text-xs font-medium block mb-1">Workspace path (for on-demand scan)</label>
            <div className="flex gap-1.5">
              <input
                value={wsPath}
                onChange={(e) => setWsPath(e.target.value)}
                className="flex-1 rounded border border-border bg-paper px-2.5 py-1 text-xs font-mono"
              />
              <button onClick={runSearch} className="px-2.5 py-1 rounded bg-primary text-primary-ink text-xs font-medium">
                Search
              </button>
            </div>
          </div>

          <div>
            <div className="flex justify-between text-xs mb-1">
              <span>Similarity threshold</span>
              <span className="font-mono tabular-nums">{threshold.toFixed(2)}</span>
            </div>
            <input
              type="range"
              min="0.4"
              max="0.98"
              step="0.02"
              value={threshold}
              onChange={(e) => setThreshold(parseFloat(e.target.value))}
              className="w-full accent-primary"
            />
            <div className="mt-1 text-[11px] font-mono text-ink-muted">Weights: T1 0.30 · T2 0.40 · T3 0.30</div>
          </div>

          <button
            onClick={makeRuleFromSeed}
            disabled={!selectedFinding}
            className="w-full py-1.5 rounded border border-signal-ai/40 bg-signal-ai/10 text-signal-ai text-xs font-medium disabled:opacity-50"
          >
            Make rule from this finding
          </button>

          {statusMsg ? (
            <div className="rounded border border-primary/40 bg-primary/10 px-3 py-2 text-xs text-primary">{statusMsg}</div>
          ) : null}

          <div className="space-y-2 max-h-64 overflow-y-auto pt-2 border-t border-border">
            {filteredVariants.map((v) => (
              <div
                key={v.id}
                onClick={() => setSelectedVariant(v)}
                className={`rounded border p-2.5 text-xs cursor-pointer ${
                  selectedVariant?.id === v.id ? "border-primary bg-primary/5" : "border-border bg-paper"
                }`}
              >
                <div className="flex items-center justify-between font-mono">
                  <span className="font-semibold truncate">{v.file_path}:{v.start_line}</span>
                  <span className="text-signal-ai shrink-0">{v.match_tier} · {(v.similarity * 100).toFixed(0)}%</span>
                </div>
                <div className="mt-2 flex flex-wrap gap-1.5">
                  <button onClick={() => confirmAndInduce(v.id, false)} className="px-2 py-0.5 rounded bg-primary text-primary-ink text-[11px]">
                    Confirm
                  </button>
                  <button onClick={() => confirmAndInduce(v.id, true)} className="px-2 py-0.5 rounded border border-signal-ai/40 text-signal-ai text-[11px]">
                    Confirm & induce rule
                  </button>
                  <button onClick={() => rejectVariant(v.id)} className="px-2 py-0.5 rounded border border-border text-ink-muted text-[11px] hover:bg-surface-subtle">
                    Reject (FP)
                  </button>
                </div>
              </div>
            ))}
          </div>
        </div>

        {/* Right: Signature SVG Variant Cluster Graph */}
        <div className="lg:col-span-8">
          <VariantMapGraph
            rootLabel={selectedFinding?.title || "Seed Finding"}
            variants={filteredVariants}
            selectedId={selectedVariant?.id}
            onSelect={(v) => setSelectedVariant(v)}
          />
        </div>
      </div>
    </AppShell>
  );
}
