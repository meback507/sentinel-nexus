"use client";

import React, { useEffect, useState } from "react";
import { AppShell } from "@/components/AppShell";
import { SeverityBadge } from "@/components/SeverityBadge";
import { apiFetch } from "@/lib/api";

interface RuleCatalogData {
  custom_rules: Array<{ id: string; name: string; severity: string; regex?: string; languages: string[] }>;
  learned_rules: Array<{ id: string; name: string; language: string; status: string; pattern_regex?: string }>;
  open_rules_stats?: { total_rules?: number; sonarqube_count?: number };
}

interface SonarRule {
  id: string;
  name: string;
  severity: string;
  cwe?: string;
  languages: string[];
}

export default function RuleStudioPage() {
  const [data, setData] = useState<RuleCatalogData | null>(null);
  const [sonarRules, setSonarRules] = useState<SonarRule[]>([]);
  const [sonarFilter, setSonarFilter] = useState("");
  const [prompt, setPrompt] = useState("");
  const [generatedYaml, setGeneratedYaml] = useState("");
  const [testRegex, setTestRegex] = useState("subprocess\\.run.*shell\\s*=\\s*True");
  const [sampleCode, setSampleCode] = useState("subprocess.run(cmd, shell=True)");
  const [testOut, setTestOut] = useState("");
  const [msg, setMsg] = useState<string | null>(null);

  const load = () => {
    apiFetch<RuleCatalogData>("/rules").then(setData).catch(() => {});
    apiFetch<SonarRule[]>("/rules/sonar").then(setSonarRules).catch(() => {});
  };

  useEffect(() => {
    load();
  }, []);

  const synthesizeRule = async () => {
    setMsg(null);
    const res = await apiFetch<Record<string, unknown>>("/rules/nl-generate", {
      method: "POST",
      body: JSON.stringify({ prompt, save: true }),
    });
    setGeneratedYaml(String(res.yaml_representation || JSON.stringify(res, null, 2)));
    if (res.regex) setTestRegex(String(res.regex));
    setMsg("Synthesized and persisted custom rule.");
    load();
  };

  const promoteLearned = async (id: string) => {
    setMsg(null);
    try {
      await apiFetch(`/rules/learned/${id}/promote`, { method: "POST" });
      setMsg("Promoted learned rule to active scanner pipeline.");
      load();
    } catch (e) {
      setMsg(e instanceof Error ? e.message : "Rule promotion blocked by validator");
    }
  };

  const testSnippet = async () => {
    const res = await apiFetch<Record<string, unknown>>("/rules/test", {
      method: "POST",
      body: JSON.stringify({ regex: testRegex, sample_code: sampleCode, language: "python" }),
    });
    setTestOut(JSON.stringify(res, null, 2));
  };

  const shownSonar = sonarRules
    .filter((r) => !sonarFilter || r.name.toLowerCase().includes(sonarFilter.toLowerCase()) || r.id.toLowerCase().includes(sonarFilter.toLowerCase()))
    .slice(0, 40);

  return (
    <AppShell title="W5 · Rule Studio & SonarQube RSPEC Catalog">
      {msg ? <div className="mb-4 rounded-card border border-primary/40 bg-primary/10 px-4 py-2 text-xs text-primary">{msg}</div> : null}

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6 mb-6">
        <div className="rounded-card border border-border bg-surface p-4 space-y-3">
          <h2 className="text-sm font-semibold">Natural-language rule synthesizer</h2>
          <textarea
            rows={3}
            value={prompt}
            onChange={(e) => setPrompt(e.target.value)}
            placeholder="Flag SQL query formatting inside Python cursor.execute calls..."
            className="w-full rounded border border-border bg-paper p-2.5 text-xs"
          />
          <button onClick={synthesizeRule} className="px-3 py-1.5 rounded bg-primary text-primary-ink text-xs font-medium">
            Generate & save rule
          </button>
          <textarea
            rows={5}
            value={generatedYaml}
            onChange={(e) => setGeneratedYaml(e.target.value)}
            placeholder="Generated YAML / rule spec appears here..."
            className="w-full rounded border border-border bg-paper p-2.5 text-xs font-mono"
          />
        </div>

        <div className="rounded-card border border-border bg-surface p-4 space-y-3">
          <h2 className="text-sm font-semibold">Live test bench (validation harness)</h2>
          <input
            value={testRegex}
            onChange={(e) => setTestRegex(e.target.value)}
            className="w-full rounded border border-border bg-paper px-2.5 py-1.5 text-xs font-mono"
            placeholder="Regex pattern..."
          />
          <textarea
            rows={4}
            value={sampleCode}
            onChange={(e) => setSampleCode(e.target.value)}
            className="w-full rounded border border-border bg-paper p-2.5 text-xs font-mono"
          />
          <button onClick={testSnippet} className="px-3 py-1.5 rounded border border-border text-xs font-medium hover:bg-surface-subtle">
            Validate against snippet
          </button>
          {testOut ? (
            <pre className="rounded border border-border bg-paper p-3 text-xs font-mono overflow-x-auto">{testOut}</pre>
          ) : null}
        </div>
      </div>

      {/* Learned Rules & Custom Rules */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6 mb-6">
        <div className="rounded-card border border-border bg-surface p-4">
          <h2 className="text-sm font-semibold mb-2">Induced / learned rules ({data?.learned_rules?.length ?? 0})</h2>
          <div className="space-y-2 max-h-60 overflow-y-auto">
            {(data?.learned_rules || []).map((lr) => (
              <div key={lr.id} className="rounded border border-border bg-paper p-2.5 flex items-center justify-between text-xs">
                <div>
                  <div className="font-medium">{lr.name}</div>
                  <div className="font-mono text-ink-muted">
                    {lr.status} · {lr.language}
                  </div>
                </div>
                {lr.status !== "promoted" ? (
                  <button onClick={() => promoteLearned(lr.id)} className="px-2 py-1 rounded bg-primary text-primary-ink text-[11px]">
                    Promote
                  </button>
                ) : null}
              </div>
            ))}
            {(data?.learned_rules?.length ?? 0) === 0 ? (
              <p className="text-xs text-ink-muted">Induce rules from W3 Variant Map to validate and promote them here.</p>
            ) : null}
          </div>
        </div>

        <div className="rounded-card border border-border bg-surface p-4">
          <h2 className="text-sm font-semibold mb-2">Custom active rules ({data?.custom_rules?.length ?? 0})</h2>
          <div className="space-y-2 max-h-60 overflow-y-auto">
            {(data?.custom_rules || []).map((r) => (
              <div key={r.id} className="rounded border border-border bg-paper p-2.5 flex items-center justify-between text-xs">
                <span className="font-medium">{r.name}</span>
                <SeverityBadge severity={r.severity} />
              </div>
            ))}
          </div>
        </div>
      </div>

      {/* SonarQube RSPEC & Open Rule DB */}
      <div className="rounded-card border border-border bg-surface p-4">
        <div className="flex items-center justify-between mb-3 gap-4">
          <h2 className="text-sm font-semibold">SonarQube RSPEC & community rule pack ({sonarRules.length} total)</h2>
          <input
            value={sonarFilter}
            onChange={(e) => setSonarFilter(e.target.value)}
            placeholder="Filter by RSPEC ID or title..."
            className="rounded border border-border bg-paper px-2.5 py-1 text-xs w-64"
          />
        </div>
        <div className="overflow-x-auto max-h-72 overflow-y-auto">
          <table className="w-full text-xs">
            <thead>
              <tr className="border-b border-border text-left text-ink-muted">
                <th className="py-1.5 pr-3">Rule ID</th>
                <th className="py-1.5 px-3">Severity</th>
                <th className="py-1.5 px-3">Languages</th>
                <th className="py-1.5 pl-3">Name</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-border">
              {shownSonar.map((r) => (
                <tr key={r.id}>
                  <td className="py-1.5 pr-3 font-mono">{r.id}</td>
                  <td className="py-1.5 px-3">
                    <SeverityBadge severity={r.severity} />
                  </td>
                  <td className="py-1.5 px-3 font-mono text-ink-muted">{(r.languages || []).join(", ")}</td>
                  <td className="py-1.5 pl-3">{r.name}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </AppShell>
  );
}
