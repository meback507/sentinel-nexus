"use client";

import React, { useEffect, useState } from "react";
import { AppShell } from "@/components/AppShell";
import { apiFetch } from "@/lib/api";

interface DepTreeNode {
  name: string;
  version: string;
  fixed_version?: string;
  ecosystem: string;
  license: string;
  direct: boolean;
  vulnerabilities: Array<{ finding_id: string; cve?: string; severity: string; reachability: string }>;
}

export default function SupplyChainPage() {
  const [sbomFormat, setSbomFormat] = useState<"cyclonedx" | "spdx" | "openvex">("cyclonedx");
  const [sbom, setSbom] = useState<Record<string, unknown> | null>(null);
  const [depTree, setDepTree] = useState<DepTreeNode[]>([]);
  const [attackPath, setAttackPath] = useState<Record<string, unknown> | null>(null);
  const [rasp, setRasp] = useState<Record<string, unknown> | null>(null);

  useEffect(() => {
    const pid = window.localStorage.getItem("nexus_project_id") || "";
    const sbomPath = pid ? `/projects/${pid}/sbom?format=${sbomFormat}` : `/sbom?format=${sbomFormat}`;
    apiFetch<Record<string, unknown>>(sbomPath).then(setSbom).catch(() => {});
  }, [sbomFormat]);

  useEffect(() => {
    const pid = window.localStorage.getItem("nexus_project_id") || "";
    const qs = pid ? `?project_id=${pid}` : "";
    apiFetch<Record<string, unknown>>(`/runtime/attack-path${qs}`).then(setAttackPath).catch(() => {});
    apiFetch<Record<string, unknown>>("/runtime/rasp").then(setRasp).catch(() => {});
    if (pid) {
      apiFetch<{ tree: DepTreeNode[] }>(`/projects/${pid}/dependencies/tree`)
        .then((res) => setDepTree(res.tree || []))
        .catch(() => {});
    }
  }, []);

  const components =
    (sbom?.components as Array<Record<string, string>> | undefined) ||
    (sbom?.packages as Array<Record<string, string>> | undefined) ||
    [];

  return (
    <AppShell title="Supply chain, CycloneDX/SPDX SBOM & Dependency Tree">
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        <div className="lg:col-span-2 space-y-6">
          <div className="rounded-card border border-border bg-surface p-4">
            <div className="flex flex-wrap items-center justify-between gap-2 mb-3">
              <h2 className="text-sm font-semibold">SBOM &amp; Attestation ({components.length} components)</h2>
              <div className="flex gap-1.5 text-xs">
                {(["cyclonedx", "spdx", "openvex"] as const).map((fmt) => (
                  <button
                    key={fmt}
                    onClick={() => setSbomFormat(fmt)}
                    className={`px-2.5 py-1 rounded border uppercase font-mono text-[11px] ${
                      sbomFormat === fmt ? "border-primary bg-primary/10 text-primary font-semibold" : "border-border text-ink-muted"
                    }`}
                  >
                    {fmt}
                  </button>
                ))}
              </div>
            </div>
            <div className="overflow-x-auto max-h-72 overflow-y-auto">
              <table className="w-full text-xs">
                <thead>
                  <tr className="border-b border-border text-left text-ink-muted">
                    <th className="py-2 pr-3">Package</th>
                    <th className="py-2 px-3">Version</th>
                    <th className="py-2 px-3">Identifier / License</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-border font-mono">
                  {components.map((c, idx) => (
                    <tr key={idx}>
                      <td className="py-2 pr-3">{c.name}</td>
                      <td className="py-2 px-3">{c.version || c.versionInfo}</td>
                      <td className="py-2 px-3 text-ink-muted">{c.purl || c.licenseDeclared || "SPDXRef"}</td>
                    </tr>
                  ))}
                  {components.length === 0 ? (
                    <tr>
                      <td colSpan={3} className="py-6 text-center text-ink-muted font-sans">
                        No SCA packages indexed for this project yet.
                      </td>
                    </tr>
                  ) : null}
                </tbody>
              </table>
            </div>
          </div>

          <div className="rounded-card border border-border bg-surface p-4">
            <h2 className="text-sm font-semibold mb-3">Reachable Dependency Tree ({depTree.length})</h2>
            <div className="space-y-2 max-h-64 overflow-y-auto">
              {depTree.map((node) => (
                <div key={`${node.name}@${node.version}`} className="rounded border border-border bg-paper p-2.5 text-xs">
                  <div className="flex items-center justify-between font-mono">
                    <span className="font-semibold">
                      {node.name}@{node.version}
                    </span>
                    <span className="text-[11px] text-ink-muted">
                      {node.ecosystem} · {node.license} · {node.direct ? "direct" : "transitive"}
                    </span>
                  </div>
                  <div className="mt-1.5 flex flex-wrap gap-1.5">
                    {node.vulnerabilities.map((v) => (
                      <span key={v.finding_id} className="rounded border border-border px-1.5 py-0.5 text-[10px] font-mono">
                        {v.cve || v.finding_id} · {v.severity} · {v.reachability}
                      </span>
                    ))}
                  </div>
                </div>
              ))}
              {depTree.length === 0 ? (
                <div className="text-xs text-ink-muted">Select a project in header to load its dependency tree.</div>
              ) : null}
            </div>
          </div>
        </div>

        <div className="space-y-4">
          <div className="rounded-card border border-border bg-surface p-4">
            <h2 className="text-sm font-semibold mb-2">Attack path graph</h2>
            <pre className="rounded border border-border bg-paper p-2.5 text-[11px] font-mono overflow-x-auto max-h-48">
              {JSON.stringify(attackPath || {}, null, 2)}
            </pre>
          </div>
          <div className="rounded-card border border-border bg-surface p-4">
            <h2 className="text-sm font-semibold mb-2">RASP runtime telemetry</h2>
            <pre className="rounded border border-border bg-paper p-2.5 text-[11px] font-mono overflow-x-auto max-h-48">
              {JSON.stringify(rasp || {}, null, 2)}
            </pre>
          </div>
        </div>
      </div>
    </AppShell>
  );
}
