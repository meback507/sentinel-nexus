"use client";

import React, { useEffect, useState } from "react";
import { AppShell } from "@/components/AppShell";
import { apiFetch, getApiOrigin, getAuthToken, ProjectItem } from "@/lib/api";

interface MemoryItem {
  id: string;
  kind: string;
  pattern_key: string;
  verdict_summary: string;
}

export default function ProjectsManagementPage() {
  const [projects, setProjects] = useState<ProjectItem[]>([]);
  const [selected, setSelected] = useState<ProjectItem | null>(null);
  const [name, setName] = useState("");
  const [gitUrl, setGitUrl] = useState("");
  const [gitBranch, setGitBranch] = useState("main");
  const [exposure, setExposure] = useState("internal");
  const [llmPolicy, setLlmPolicy] = useState("local_only");
  const [criticality, setCriticality] = useState("1.0");
  const [memories, setMemories] = useState<MemoryItem[]>([]);
  const [memKey, setMemKey] = useState("");
  const [memSummary, setMemSummary] = useState("");
  const [scanEvents, setScanEvents] = useState<string[]>([]);
  const [statusMsg, setStatusMsg] = useState<string | null>(null);

  const loadProjects = (preserveId?: string) => {
    apiFetch<ProjectItem[]>("/projects")
      .then((list) => {
        setProjects(list);
        const pick = list.find((p) => p.id === (preserveId || selected?.id)) || list[0] || null;
        if (pick) selectProject(pick);
      })
      .catch(() => {});
  };

  const selectProject = (p: ProjectItem) => {
    setSelected(p);
    setName(p.name || "");
    setGitUrl(p.git_url || "");
    setGitBranch(p.git_branch || "main");
    setExposure(p.exposure || "internal");
    setLlmPolicy(p.llm_policy || "local_only");
    setCriticality(String(p.criticality ?? 1.0));
    apiFetch<{ items: MemoryItem[] }>(`/projects/${p.id}/memories`)
      .then((r) => setMemories(r.items || []))
      .catch(() => setMemories([]));
  };

  useEffect(() => {
    loadProjects();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const saveProject = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!selected) return;
    setStatusMsg(null);
    try {
      const updated = await apiFetch<ProjectItem>(`/projects/${selected.id}`, {
        method: "PATCH",
        body: JSON.stringify({
          name,
          git_url: gitUrl,
          git_branch: gitBranch,
          exposure,
          llm_policy: llmPolicy,
          criticality: Number(criticality) || 1.0,
        }),
      });
      setStatusMsg(`Saved updates for '${updated.name}'.`);
      loadProjects(updated.id);
    } catch (err) {
      setStatusMsg(err instanceof Error ? err.message : "Failed to save project settings");
    }
  };

  const triggerLiveWsScan = async () => {
    if (!selected) return;
    setStatusMsg(null);
    setScanEvents(["Submitting scan job..."]);
    try {
      const isGitUrl = /^(https?:\/\/|ssh:\/\/|git@)/i.test(gitUrl.trim()) || /\.git$/i.test(gitUrl.trim());
      const res = await apiFetch<{ scan_id: string; status: string }>(`/projects/${selected.id}/scans`, {
        method: "POST",
        body: JSON.stringify({
          scan_type: "full",
          workspace_path: isGitUrl ? undefined : (gitUrl.trim() || undefined),
          ref: gitBranch || "main",
          async_exec: true,
        }),
      });
      setScanEvents((prev) => [...prev, `Scan ${res.scan_id.slice(0, 8)} queued — connecting WebSocket...`]);
      const tok = getAuthToken() || "";
      const apiOrigin = getApiOrigin() || window.location.origin;
      const wsUrl = apiOrigin.replace(/^http/i, "ws") + `/api/v1/scans/ws/${res.scan_id}?token=${encodeURIComponent(tok)}`;
      const ws = new WebSocket(wsUrl);
      ws.onmessage = (ev) => {
        try {
          const data = JSON.parse(ev.data);
          const label = `${data.event_type}${data.payload?.stage ? ` (${data.payload.stage})` : ""}`;
          setScanEvents((prev) => [...prev, label]);
          if (data.event_type === "scan.completed" || data.event_type === "scan.failed") {
            ws.close();
            loadProjects(selected.id);
          }
        } catch {
          setScanEvents((prev) => [...prev, String(ev.data)]);
        }
      };
      ws.onerror = () => setScanEvents((prev) => [...prev, "WebSocket disconnected — check Scans overview."]);
    } catch (err) {
      setStatusMsg(err instanceof Error ? err.message : "Scan trigger failed");
    }
  };

  const addMemory = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!selected || !memKey.trim()) return;
    try {
      await apiFetch(`/projects/${selected.id}/memories`, {
        method: "POST",
        body: JSON.stringify({ kind: "sanitizer", pattern_key: memKey.trim(), verdict_summary: memSummary.trim() || "Safe sanitizer" }),
      });
      setMemKey("");
      setMemSummary("");
      selectProject(selected);
    } catch (err) {
      setStatusMsg(err instanceof Error ? err.message : "Failed to save memory");
    }
  };

  const purgeProject = async () => {
    if (!selected) return;
    try {
      await apiFetch(`/projects/${selected.id}/purge`, { method: "DELETE" });
      setStatusMsg(`Purged scan findings & vectors for '${selected.name}'.`);
      loadProjects(selected.id);
    } catch (err) {
      setStatusMsg(err instanceof Error ? err.message : "Purge failed");
    }
  };

  const deleteProject = async () => {
    if (!selected) return;
    try {
      await apiFetch(`/projects/${selected.id}`, { method: "DELETE" });
      setStatusMsg(`Deleted project '${selected.name}'.`);
      setSelected(null);
      loadProjects();
    } catch (err) {
      setStatusMsg(err instanceof Error ? err.message : "Delete failed");
    }
  };

  return (
    <AppShell title="Projects, Git Repositories & Pipeline Controls" onScanComplete={() => loadProjects()}>
      {statusMsg ? (
        <div role="status" className="mb-4 rounded-card border border-primary/40 bg-primary/10 px-4 py-2 text-xs text-primary">
          {statusMsg}
        </div>
      ) : null}

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        <div className="lg:col-span-4 rounded-card border border-border bg-surface p-3 divide-y divide-border max-h-[75vh] overflow-y-auto">
          {projects.map((p) => (
            <button
              key={p.id}
              onClick={() => selectProject(p)}
              className={`w-full text-left py-2.5 px-2.5 hover:bg-surface-subtle ${
                selected?.id === p.id ? "bg-primary/5 border-l-2 border-l-primary" : ""
              }`}
            >
              <div className="flex items-center justify-between gap-2">
                <span className="text-xs font-semibold truncate">{p.name}</span>
                <span className="rounded border border-border px-1.5 py-0.5 text-[10px] font-mono">
                  {p.exposure || "internal"}
                </span>
              </div>
              <div className="text-[11px] font-mono text-ink-muted truncate mt-0.5">{p.git_url || "."}</div>
              <div className="text-[10px] text-ink-muted mt-0.5">
                Branch: <span className="font-mono">{p.git_branch || "main"}</span> · LLM: <span className="font-mono">{p.llm_policy || "local_only"}</span>
              </div>
            </button>
          ))}
          {projects.length === 0 ? (
            <div className="py-8 text-center text-xs text-ink-muted">
              No projects yet. Click &ldquo;+ Add Git / Project&rdquo; in the top header.
            </div>
          ) : null}
        </div>

        <div className="lg:col-span-8 space-y-6">
          {selected ? (
            <>
              <form onSubmit={saveProject} className="rounded-card border border-border bg-surface p-5 space-y-3 text-xs">
                <div className="flex items-center justify-between border-b border-border pb-2.5">
                  <h2 className="text-sm font-semibold">Repository &amp; Policy Settings</h2>
                  <div className="flex items-center gap-2">
                    <button
                      type="button"
                      onClick={triggerLiveWsScan}
                      className="px-3 py-1 rounded bg-primary text-primary-ink font-medium"
                    >
                      Run Live WS Scan
                    </button>
                    <button
                      type="button"
                      onClick={purgeProject}
                      className="px-2.5 py-1 rounded border border-border hover:bg-surface-subtle"
                    >
                      Purge Data
                    </button>
                    <button
                      type="button"
                      onClick={deleteProject}
                      className="px-2.5 py-1 rounded border border-sev-critical/40 text-sev-critical hover:bg-sev-critical/10"
                    >
                      Delete
                    </button>
                  </div>
                </div>

                <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                  <div>
                    <label className="block font-medium mb-1">Project Name</label>
                    <input value={name} onChange={(e) => setName(e.target.value)} className="w-full rounded border border-border bg-paper px-2.5 py-1.5" />
                  </div>
                  <div>
                    <label className="block font-medium mb-1">Git URL or Workspace Path</label>
                    <input value={gitUrl} onChange={(e) => setGitUrl(e.target.value)} className="w-full rounded border border-border bg-paper px-2.5 py-1.5 font-mono" />
                  </div>
                  <div>
                    <label className="block font-medium mb-1">Branch</label>
                    <input value={gitBranch} onChange={(e) => setGitBranch(e.target.value)} className="w-full rounded border border-border bg-paper px-2.5 py-1.5 font-mono" />
                  </div>
                  <div>
                    <label className="block font-medium mb-1">Exposure</label>
                    <select value={exposure} onChange={(e) => setExposure(e.target.value)} className="w-full rounded border border-border bg-paper px-2.5 py-1.5">
                      <option value="internal">Internal</option>
                      <option value="internet">Internet-facing</option>
                      <option value="offline">Offline / Air-gapped</option>
                    </select>
                  </div>
                  <div>
                    <label className="block font-medium mb-1">Project LLM Policy</label>
                    <select value={llmPolicy} onChange={(e) => setLlmPolicy(e.target.value)} className="w-full rounded border border-border bg-paper px-2.5 py-1.5">
                      <option value="local_only">Local only (Ollama/vLLM)</option>
                      <option value="external_ok">Allow Cloud LLM (Redacted)</option>
                      <option value="none">Disabled</option>
                    </select>
                  </div>
                  <div>
                    <label className="block font-medium mb-1">Asset Criticality Multiplier</label>
                    <input type="number" step="0.1" min="0.5" max="3.0" value={criticality} onChange={(e) => setCriticality(e.target.value)} className="w-full rounded border border-border bg-paper px-2.5 py-1.5 font-mono" />
                  </div>
                </div>
                <div className="flex justify-end pt-1">
                  <button type="submit" className="px-4 py-1.5 rounded bg-primary text-primary-ink font-medium">
                    Save Project Config
                  </button>
                </div>
              </form>

              {scanEvents.length > 0 ? (
                <div className="rounded-card border border-border bg-surface p-4 text-xs">
                  <h3 className="font-semibold mb-2">Live Scan Stage Stream (WebSocket)</h3>
                  <ul className="space-y-1 font-mono text-[11px] bg-paper p-3 rounded border border-border max-h-40 overflow-y-auto">
                    {scanEvents.map((ev, i) => (
                      <li key={i}>• {ev}</li>
                    ))}
                  </ul>
                </div>
              ) : null}

              <div className="rounded-card border border-border bg-surface p-4 text-xs space-y-3">
                <h3 className="text-sm font-semibold">Project Triage Memories &amp; Learned Sanitizers ({memories.length})</h3>
                <form onSubmit={addMemory} className="flex flex-wrap gap-2">
                  <input value={memKey} onChange={(e) => setMemKey(e.target.value)} placeholder="Sanitizer / helper symbol (e.g. clean_html)" className="flex-1 min-w-[180px] rounded border border-border bg-paper px-2.5 py-1.5 font-mono" />
                  <input value={memSummary} onChange={(e) => setMemSummary(e.target.value)} placeholder="Verdict reason" className="flex-1 min-w-[180px] rounded border border-border bg-paper px-2.5 py-1.5" />
                  <button type="submit" className="px-3 py-1.5 rounded border border-border font-medium hover:bg-surface-subtle">
                    Add Memory
                  </button>
                </form>
                <div className="divide-y divide-border">
                  {memories.map((m) => (
                    <div key={m.id} className="py-1.5 flex items-center justify-between gap-2">
                      <span className="font-mono font-medium">{m.pattern_key}</span>
                      <span className="text-ink-muted">{m.verdict_summary}</span>
                    </div>
                  ))}
                </div>
              </div>
            </>
          ) : null}
        </div>
      </div>
    </AppShell>
  );
}
