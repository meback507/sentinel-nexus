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

interface BlastReport {
  cisa_kev?: boolean;
  total_projects_scanned: number;
  impacted_projects_count: number;
  total_finding_hits: number;
  total_code_vector_hits: number;
  impacted_services: Array<{
    project_id: string;
    project_name: string;
    exposure: string;
    blast_score: number;
    matching_findings: Array<{ title: string; severity: string }>;
    matching_code_vectors: Array<{ file_path: string; symbol: string }>;
  }>;
}

export default function SupplyChainPage() {
  const [sbomFormat, setSbomFormat] = useState<"cyclonedx" | "spdx" | "openvex">("cyclonedx");
  const [sbom, setSbom] = useState<Record<string, unknown> | null>(null);
  const [depTree, setDepTree] = useState<DepTreeNode[]>([]);
  const [attackPath, setAttackPath] = useState<Record<string, unknown> | null>(null);
  const [rasp, setRasp] = useState<Record<string, unknown> | null>(null);
  const [sweepCve, setSweepCve] = useState("CVE-2021-44228");
  const [sweepPkg, setSweepPkg] = useState("");
  const [blastReport, setBlastReport] = useState<BlastReport | null>(null);
  const [otelEndpoints, setOtelEndpoints] = useState("/api/v1/orders");
  const [otelPackages, setOtelPackages] = useState("requests");
  const [telemetryMsg, setTelemetryMsg] = useState<string | null>(null);
  const [cosignImage, setCosignImage] = useState("ghcr.io/sentinel-nexus/api:2.0.0");
  const [cosignResult, setCosignResult] = useState<Record<string, unknown> | null>(null);
  const [slsaBundle, setSlsaBundle] = useState<Record<string, unknown> | null>(null);

  useEffect(() => {
    const pid = window.localStorage.getItem("nexus_project_id") || "";
    const sbomPath = pid ? `/projects/${pid}/sbom?format=${sbomFormat}` : `/sbom?format=${sbomFormat}`;
    apiFetch<Record<string, unknown>>(sbomPath).then(setSbom).catch(() => {});
  }, [sbomFormat]);

  const loadSupplyData = () => {
    const pid = window.localStorage.getItem("nexus_project_id") || "";
    const qs = pid ? `?project_id=${pid}` : "";
    apiFetch<Record<string, unknown>>(`/runtime/attack-path${qs}`).then(setAttackPath).catch(() => {});
    apiFetch<Record<string, unknown>>("/runtime/rasp").then(setRasp).catch(() => {});
    if (pid) {
      apiFetch<{ tree: DepTreeNode[] }>(`/projects/${pid}/dependencies/tree`)
        .then((res) => setDepTree(res.tree || []))
        .catch(() => {});
    }
  };

  useEffect(() => {
    loadSupplyData();
  }, []);

  const runBlastSweep = async (e: React.FormEvent) => {
    e.preventDefault();
    const res = await apiFetch<BlastReport>("/intel/blast-radius/sweep", {
      method: "POST",
      body: JSON.stringify({ cve_id: sweepCve || undefined, package_name: sweepPkg || undefined }),
    }).catch(() => null);
    if (res) setBlastReport(res);
  };

  const ingestTelemetry = async () => {
    const pid = window.localStorage.getItem("nexus_project_id") || "";
    if (!pid) {
      setTelemetryMsg("Select a project in header first to push live OTel/eBPF spans.");
      return;
    }
    try {
      const res = await apiFetch<{ recalibrated_findings: number; loaded_packages_count: number }>("/runtime/telemetry", {
        method: "POST",
        body: JSON.stringify({
          project_id: pid,
          invoked_endpoints: otelEndpoints.split(",").map((s) => s.trim()).filter(Boolean),
          loaded_packages: otelPackages.split(",").map((s) => s.trim()).filter(Boolean),
          source: "opentelemetry",
        }),
      });
      setTelemetryMsg(`Ingested OTel/eBPF trace (${res.loaded_packages_count} loaded packages) -> recalibrated ${res.recalibrated_findings} finding(s).`);
      loadSupplyData();
    } catch (e) {
      setTelemetryMsg(e instanceof Error ? e.message : "Failed to push runtime telemetry");
    }
  };

  const verifyCosign = async () => {
    const res = await apiFetch<Record<string, unknown>>("/supply-chain/cosign/verify", {
      method: "POST",
      body: JSON.stringify({ image_ref: cosignImage }),
    }).catch((e) => ({ verified: false, reason: String(e) }));
    setCosignResult(res);
  };

  const generateSignedSlsaVex = async () => {
    const pid = window.localStorage.getItem("nexus_project_id") || undefined;
    const res = await apiFetch<Record<string, unknown>>("/supply-chain/slsa-vex/attest", {
      method: "POST",
      body: JSON.stringify({ project_id: pid }),
    }).catch((e) => ({ error: String(e) }));
    setSlsaBundle(res);
  };

  const components =
    (sbom?.components as Array<Record<string, string>> | undefined) ||
    (sbom?.packages as Array<Record<string, string>> | undefined) ||
    [];

  return (
    <AppShell title="Supply chain, CNAPP Attack Path & Org Blast-Radius">
      {/* Org-Wide Zero-Day / KEV Blast-Radius Sweeper */}
      <form onSubmit={runBlastSweep} className="mb-6 rounded-card border border-border bg-surface p-4 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h2 className="text-sm font-semibold">Org-Wide Zero-Day / CISA KEV Blast-Radius Sweeper</h2>
            <p className="text-xs text-ink-muted">Sweeps all org repositories, SBOM packages, and `code_vectors` for vulnerable exposure.</p>
          </div>
          <div className="flex flex-wrap gap-2 text-xs">
            <input value={sweepCve} onChange={(e) => setSweepCve(e.target.value)} placeholder="CVE ID (e.g. CVE-2021-44228)" className="rounded border border-border bg-paper px-2.5 py-1 font-mono" />
            <input value={sweepPkg} onChange={(e) => setSweepPkg(e.target.value)} placeholder="Package / symbol token" className="rounded border border-border bg-paper px-2.5 py-1 font-mono" />
            <button type="submit" className="px-3 py-1 rounded bg-primary text-primary-ink font-medium">
              Sweep Org
            </button>
          </div>
        </div>
        {blastReport ? (
          <div className="rounded border border-border bg-paper p-3 text-xs space-y-2">
            <div className="flex flex-wrap gap-4 font-mono">
              <span>Scanned Projects: <strong>{blastReport.total_projects_scanned}</strong></span>
              <span>Impacted: <strong>{blastReport.impacted_projects_count}</strong></span>
              <span>Finding Hits: <strong>{blastReport.total_finding_hits}</strong></span>
              <span>Vector Matches: <strong>{blastReport.total_code_vector_hits}</strong></span>
              {blastReport.cisa_kev ? <span className="text-sev-critical font-semibold">CISA KEV ACTIVE</span> : null}
            </div>
            {blastReport.impacted_services.map((svc) => (
              <div key={svc.project_id} className="flex items-center justify-between border-t border-border pt-1.5">
                <span className="font-semibold">{svc.project_name} <span className="font-mono text-ink-muted">({svc.exposure})</span></span>
                <span className="font-mono text-ink-muted">Findings: {svc.matching_findings.length} · Vectors: {svc.matching_code_vectors.length} · Blast Score {svc.blast_score}</span>
              </div>
            ))}
          </div>
        ) : null}
      </form>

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
            <div className="overflow-x-auto max-h-64 overflow-y-auto">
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
            <div className="space-y-2 max-h-56 overflow-y-auto">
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
          <div className="rounded-card border border-border bg-surface p-4 space-y-2 text-xs">
            <h2 className="text-sm font-semibold">Live Production Telemetry (OTel / eBPF)</h2>
            <input value={otelEndpoints} onChange={(e) => setOtelEndpoints(e.target.value)} placeholder="Invoked routes (comma separated)" className="w-full rounded border border-border bg-paper px-2 py-1 font-mono" />
            <input value={otelPackages} onChange={(e) => setOtelPackages(e.target.value)} placeholder="Loaded runtime packages" className="w-full rounded border border-border bg-paper px-2 py-1 font-mono" />
            <button onClick={ingestTelemetry} className="w-full py-1.5 rounded bg-signal-ai text-white font-medium">
              Calibrate Reachability via OTel/eBPF
            </button>
            {telemetryMsg ? <div className="text-primary">{telemetryMsg}</div> : null}
          </div>

          <div className="rounded-card border border-border bg-surface p-4">
            <h2 className="text-sm font-semibold mb-2">Code-to-Cloud CNAPP Attack Paths</h2>
            <pre className="rounded border border-border bg-paper p-2.5 text-[11px] font-mono overflow-x-auto max-h-48">
              {JSON.stringify(attackPath || {}, null, 2)}
            </pre>
          </div>

          <div className="rounded-card border border-border bg-surface p-4">
            <h2 className="text-sm font-semibold mb-2">RASP & Runtime Profiles</h2>
            <pre className="rounded border border-border bg-paper p-2.5 text-[11px] font-mono overflow-x-auto max-h-40">
              {JSON.stringify(rasp || {}, null, 2)}
            </pre>
          </div>

          <div className="rounded-card border border-border bg-surface p-4 space-y-2 text-xs">
            <h2 className="text-sm font-semibold">Sigstore Cosign &amp; Signed SLSA / OpenVEX</h2>
            <input value={cosignImage} onChange={(e) => setCosignImage(e.target.value)} placeholder="Container image ref" className="w-full rounded border border-border bg-paper px-2 py-1 font-mono" />
            <div className="flex gap-2">
              <button onClick={verifyCosign} className="flex-1 py-1.5 rounded border border-border hover:bg-surface-subtle font-medium">
                Verify Cosign Sig
              </button>
              <button onClick={generateSignedSlsaVex} className="flex-1 py-1.5 rounded bg-primary text-primary-ink font-medium">
                Sign SLSA + VEX Bundle
              </button>
            </div>
            {(cosignResult || slsaBundle) ? (
              <pre className="rounded border border-border bg-paper p-2 text-[10px] font-mono overflow-x-auto max-h-40">
                {JSON.stringify({ cosign: cosignResult, slsa_vex: slsaBundle }, null, 2)}
              </pre>
            ) : null}
          </div>
        </div>
      </div>
    </AppShell>
  );
}
