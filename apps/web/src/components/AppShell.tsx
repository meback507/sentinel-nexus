"use client";

import React, { useEffect, useState } from "react";
import Link from "next/link";
import { usePathname, useRouter } from "next/navigation";
import {
  Activity,
  Bot,
  Box,
  Command,
  Cpu,
  FileCode2,
  FileText,
  GitBranch,
  LayoutDashboard,
  ListChecks,
  LogOut,
  Moon,
  Play,
  Plug,
  Settings,
  ShieldAlert,
  ShieldCheck,
  Sun,
  Wrench,
  X,
} from "lucide-react";
import { apiFetch, getAuthToken, ProjectItem, setAuthToken } from "@/lib/api";

const NAV_ITEMS = [
  { href: "/", label: "Overview", icon: LayoutDashboard },
  { href: "/findings", label: "Findings", icon: ShieldAlert },
  { href: "/review-queue", label: "Review queue", icon: ListChecks, badgeKey: "review" },
  { href: "/variants", label: "Variant map", icon: GitBranch },
  { href: "/rules", label: "Rule studio", icon: FileCode2 },
  { href: "/forecast", label: "Risk forecast", icon: Activity },
  { href: "/supply-chain", label: "Supply chain", icon: Box },
  { href: "/fixes", label: "Fixes & PRs", icon: Wrench },
  { href: "/compliance", label: "Compliance", icon: ShieldCheck },
  { href: "/scorecard", label: "Scorecard", icon: Activity },
  { href: "/integrations", label: "Integrations", icon: Plug },
  { href: "/models", label: "Models", icon: Cpu },
  { href: "/audit", label: "Audit log", icon: FileText },
  { href: "/settings", label: "Settings", icon: Settings },
];

export function AppShell({
  title,
  onProjectChange,
  onScanComplete,
  children,
}: {
  title: string;
  onProjectChange?: (projectId: string) => void;
  onScanComplete?: () => void;
  children: React.ReactNode;
}) {
  const pathname = usePathname();
  const router = useRouter();
  const [dark, setDark] = useState(false);
  const [hasToken, setHasToken] = useState(true);
  const [projects, setProjects] = useState<ProjectItem[]>([]);
  const [activeProjectId, setActiveProjectId] = useState<string>("");
  const [reviewCount, setReviewCount] = useState<number>(0);

  // Command palette (Ctrl/Cmd + K)
  const [cmdOpen, setCmdOpen] = useState(false);
  const [cmdQuery, setCmdQuery] = useState("");

  // Scan Now / Add Git Project modal
  const [scanOpen, setScanOpen] = useState(false);
  const [scanPath, setScanPath] = useState("");
  const [scanType, setScanType] = useState("full");
  const [newProjName, setNewProjName] = useState("");
  const [gitBranch, setGitBranch] = useState("main");
  const [gitPat, setGitPat] = useState("");
  const [projExposure, setProjExposure] = useState("internal");
  const [scanBusy, setScanBusy] = useState(false);
  const [scanNotice, setScanNotice] = useState<string | null>(null);

  // Slide-out Security Copilot drawer
  const [copilotOpen, setCopilotOpen] = useState(false);
  const [copilotQuery, setCopilotQuery] = useState("Summarize highest priority findings and fixes");
  const [copilotReply, setCopilotReply] = useState<string>("");

  useEffect(() => {
    const tok = getAuthToken();
    setHasToken(Boolean(tok));
    setDark(document.documentElement.classList.contains("dark"));
    const storedPid = window.localStorage.getItem("nexus_project_id") || "";
    setActiveProjectId(storedPid);

    if (tok) {
      apiFetch<ProjectItem[]>("/projects")
        .then((ps) => {
          setProjects(ps);
          if (!storedPid && ps.length > 0) {
            setActiveProjectId(ps[0].id);
            window.localStorage.setItem("nexus_project_id", ps[0].id);
          }
        })
        .catch(() => {});
      apiFetch<{ total: number }>("/findings?status=open&limit=1")
        .then((res) => setReviewCount(res.total || 0))
        .catch(() => {});
    }
  }, []);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        setCmdOpen((prev) => !prev);
      } else if (e.key === "Escape") {
        setCmdOpen(false);
        setScanOpen(false);
        setCopilotOpen(false);
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);

  const handleProjectSelect = (pid: string) => {
    setActiveProjectId(pid);
    window.localStorage.setItem("nexus_project_id", pid);
    onProjectChange?.(pid);
  };

  const toggleTheme = () => {
    const next = !dark;
    document.documentElement.classList.toggle("dark", next);
    setDark(next);
  };

  const handleLogout = () => {
    setAuthToken(null);
    router.push("/login");
  };

  const handleCreateOrScan = async (runScan: boolean) => {
    setScanBusy(true);
    setScanNotice(null);
    try {
      const trimmedPath = scanPath.trim();
      const isGitUrl = /^(https?:\/\/|ssh:\/\/|git@)/i.test(trimmedPath) || /\.git$/i.test(trimmedPath);
      let targetPid = activeProjectId;
      if (newProjName.trim()) {
        const created = await apiFetch<ProjectItem>("/projects", {
          method: "POST",
          body: JSON.stringify({
            name: newProjName.trim(),
            git_url: trimmedPath || ".",
            git_branch: gitBranch.trim() || "main",
            git_pat: gitPat.trim(),
            exposure: projExposure,
            llm_policy: "local_only",
          }),
        });
        targetPid = created.id;
        setProjects((prev) => [created, ...prev]);
        handleProjectSelect(created.id);
        setNewProjName("");
        setGitPat("");
        if (!runScan) {
          setScanNotice(`Added project '${created.name}' (${created.git_branch || "main"}). Ready to scan.`);
          return;
        }
      }
      if (!targetPid) {
        throw new Error("Select an existing project or enter a new project name.");
      }
      const res = await apiFetch<{ scan_id: string; status: string; total_findings: number }>(
        `/projects/${targetPid}/scans`,
        {
          method: "POST",
          body: JSON.stringify({
            scan_type: scanType,
            workspace_path: isGitUrl ? undefined : (trimmedPath || undefined),
            ref: gitBranch.trim() || undefined,
            async_exec: false,
          }),
        }
      );
      setScanNotice(`Scan ${res.scan_id.slice(0, 8)} ${res.status}: ${res.total_findings} findings.`);
      onScanComplete?.();
    } catch (err) {
      setScanNotice(err instanceof Error ? err.message : "Scan failed");
    } finally {
      setScanBusy(false);
    }
  };

  const handleRunScan = async (e: React.FormEvent) => {
    e.preventDefault();
    await handleCreateOrScan(true);
  };

  const askCopilot = async () => {
    setCopilotReply("Analyzing findings context...");
    try {
      const res = await apiFetch<{ reply?: string; answer?: string; summary?: string; provider?: string; model?: string }>(
        "/copilot/chat",
        {
          method: "POST",
          body: JSON.stringify({ query: copilotQuery, project_id: activeProjectId || undefined }),
        }
      );
      const body = res.reply || res.answer || res.summary || JSON.stringify(res, null, 2);
      const header = res.provider && res.model ? `[${res.provider} · ${res.model}]\n\n` : "";
      setCopilotReply(header + body);
    } catch (err) {
      setCopilotReply(err instanceof Error ? err.message : "Copilot query failed");
    }
  };

  if (pathname === "/login" || pathname === "/login/") {
    return <>{children}</>;
  }

  return (
    <div className="min-h-screen flex bg-paper text-ink">
      {/* Persistent Cartographer Navigation Rail */}
      <aside className="w-60 shrink-0 border-r border-border bg-surface flex flex-col">
        <div className="h-14 px-4 border-b border-border flex items-center gap-2.5">
          <div className="h-7 w-7 rounded-md bg-primary text-primary-ink flex items-center justify-center font-mono text-xs font-bold">
            SN
          </div>
          <div>
            <div className="text-sm font-semibold tracking-tight leading-tight">Sentinel Nexus</div>
            <div className="text-[10px] font-mono uppercase tracking-wider text-ink-muted">AppSec workbench</div>
          </div>
        </div>

        <nav className="flex-1 p-2 space-y-0.5 overflow-y-auto" aria-label="Primary navigation">
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            const normPath = pathname.replace(/\/$/, "") || "/";
            const active = normPath === item.href;
            return (
              <Link
                key={item.href}
                href={item.href}
                className={`relative flex items-center justify-between gap-2 px-3 py-1.5 rounded-md text-[13px] transition-colors ${
                  active
                    ? "bg-primary/10 text-primary font-medium before:content-[''] before:absolute before:left-0 before:top-1.5 before:bottom-1.5 before:w-[3px] before:rounded-r before:bg-primary"
                    : "text-ink-muted hover:text-ink hover:bg-surface-subtle"
                }`}
              >
                <span className="flex items-center gap-2.5 truncate">
                  <Icon className="h-4 w-4 shrink-0" aria-hidden="true" />
                  <span className="truncate">{item.label}</span>
                </span>
                {item.badgeKey === "review" && reviewCount > 0 ? (
                  <span className="px-1.5 py-0.2 rounded text-[10px] font-mono bg-surface-subtle text-ink-muted tabular-nums">
                    {reviewCount}
                  </span>
                ) : null}
              </Link>
            );
          })}
        </nav>

        <div className="p-3 border-t border-border flex items-center justify-between text-xs text-ink-muted">
          <button
            onClick={toggleTheme}
            className="inline-flex items-center gap-1.5 px-2 py-1 rounded hover:bg-surface-subtle text-ink-muted"
            title="Toggle theme"
          >
            {dark ? <Sun className="h-3.5 w-3.5" /> : <Moon className="h-3.5 w-3.5" />}
            <span>{dark ? "Light" : "Dark"}</span>
          </button>
          {hasToken ? (
            <button
              onClick={handleLogout}
              className="inline-flex items-center gap-1 px-2 py-1 rounded hover:bg-surface-subtle text-ink-muted"
            >
              <LogOut className="h-3.5 w-3.5" />
              <span>Sign out</span>
            </button>
          ) : (
            <Link href="/login" className="text-primary font-medium hover:underline">
              Sign in
            </Link>
          )}
        </div>
      </aside>

      {/* Main Content Workspace */}
      <div className="flex-1 flex flex-col min-w-0">
        <header className="h-14 border-b border-border bg-surface px-6 flex items-center justify-between gap-4">
          <div className="flex items-center gap-4 min-w-0">
            <h1 className="text-[15px] font-semibold tracking-tight truncate">{title}</h1>
            <select
              aria-label="Active project switcher"
              value={activeProjectId}
              onChange={(e) => handleProjectSelect(e.target.value)}
              className="rounded-md border border-border bg-paper px-2.5 py-1 text-xs font-medium text-ink max-w-[200px]"
            >
              <option value="">All projects</option>
              {projects.map((p) => (
                <option key={p.id} value={p.id}>
                  {p.name}
                </option>
              ))}
            </select>
            <button
              type="button"
              onClick={() => { setScanNotice(null); setScanOpen(true); }}
              className="hidden md:inline-flex items-center px-2.5 py-1 rounded-md border border-border bg-paper text-xs font-medium text-ink hover:bg-surface-subtle"
            >
              + Add Git / Project
            </button>
          </div>

          <div className="flex items-center gap-2 shrink-0">
            <button
              type="button"
              onClick={() => setCmdOpen(true)}
              className="hidden sm:inline-flex items-center gap-1.5 px-2.5 py-1 rounded-md border border-border bg-paper text-xs text-ink-muted hover:text-ink"
            >
              <Command className="h-3 w-3" />
              <span>Jump</span>
              <kbd className="font-mono text-[10px] opacity-75">Ctrl+K</kbd>
            </button>
            <button
              type="button"
              onClick={() => setCopilotOpen(true)}
              className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-md border border-signal-ai/40 bg-signal-ai/10 text-signal-ai text-xs font-medium"
            >
              <Bot className="h-3.5 w-3.5" />
              <span>Copilot</span>
            </button>
            <button
              type="button"
              onClick={() => setScanOpen(true)}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md bg-primary text-primary-ink text-xs font-medium hover:opacity-95"
            >
              <Play className="h-3 w-3" />
              <span>Scan now</span>
            </button>
          </div>
        </header>

        <main className="flex-1 p-6 overflow-y-auto">{children}</main>
      </div>

      {/* Scan Now Modal */}
      {scanOpen ? (
        <div className="fixed inset-0 z-50 bg-black/40 flex items-center justify-center p-4" role="dialog" aria-modal="true">
          <div className="w-full max-w-md rounded-card border border-border bg-surface p-5 space-y-4">
            <div className="flex items-center justify-between">
              <h2 className="text-sm font-semibold">Add Git Project / Run Scan</h2>
              <button onClick={() => setScanOpen(false)} aria-label="Close scan dialog">
                <X className="h-4 w-4 text-ink-muted" />
              </button>
            </div>
            <form onSubmit={handleRunScan} className="space-y-3 text-xs">
              <div>
                <label className="block font-medium mb-1">New project name (leave blank to scan selected project)</label>
                <input
                  value={newProjName}
                  onChange={(e) => setNewProjName(e.target.value)}
                  placeholder="e.g. payments-api"
                  className="w-full rounded border border-border bg-paper px-2.5 py-1.5"
                />
              </div>
              <div>
                <label className="block font-medium mb-1">Git Repository URL or container workspace path</label>
                <input
                  value={scanPath}
                  onChange={(e) => setScanPath(e.target.value)}
                  placeholder="https://github.com/org/repo.git or /app/workspaces/repo"
                  className="w-full rounded border border-border bg-paper px-2.5 py-1.5 font-mono"
                />
              </div>
              <div className="grid grid-cols-2 gap-2">
                <div>
                  <label className="block font-medium mb-1">Git branch</label>
                  <input
                    value={gitBranch}
                    onChange={(e) => setGitBranch(e.target.value)}
                    placeholder="main"
                    className="w-full rounded border border-border bg-paper px-2.5 py-1.5 font-mono"
                  />
                </div>
                <div>
                  <label className="block font-medium mb-1">Exposure</label>
                  <select
                    value={projExposure}
                    onChange={(e) => setProjExposure(e.target.value)}
                    className="w-full rounded border border-border bg-paper px-2.5 py-1.5"
                  >
                    <option value="internal">Internal</option>
                    <option value="internet">Internet-facing</option>
                  </select>
                </div>
              </div>
              {newProjName.trim() ? (
                <div>
                  <label className="block font-medium mb-1">Private Git PAT (optional, Vault-encrypted)</label>
                  <input
                    type="password"
                    value={gitPat}
                    onChange={(e) => setGitPat(e.target.value)}
                    placeholder="ghp_... / glpat-... (only needed for private repos)"
                    className="w-full rounded border border-border bg-paper px-2.5 py-1.5 font-mono"
                  />
                </div>
              ) : null}
              <div>
                <label className="block font-medium mb-1">Scan profile</label>
                <select
                  value={scanType}
                  onChange={(e) => setScanType(e.target.value)}
                  className="w-full rounded border border-border bg-paper px-2.5 py-1.5"
                >
                  <option value="full">Full S0–S8 (SAST + Taint + SCA + Secrets + IaC + API + Variants)</option>
                  <option value="sast">SAST & Taint only</option>
                  <option value="sca">SCA & Dependencies</option>
                  <option value="secrets">Secrets Detection</option>
                  <option value="iac">IaC & Containers</option>
                </select>
              </div>
              {scanNotice ? (
                <div role="status" aria-live="polite" className="rounded border border-primary/40 bg-primary/10 px-3 py-2 text-primary">
                  {scanNotice}
                </div>
              ) : null}
              <div className="flex justify-end gap-2 pt-2">
                <button type="button" onClick={() => setScanOpen(false)} className="px-3 py-1.5 rounded border border-border">
                  Close
                </button>
                {newProjName.trim() ? (
                  <button
                    type="button"
                    disabled={scanBusy}
                    onClick={() => handleCreateOrScan(false)}
                    className="px-3 py-1.5 rounded border border-border font-medium hover:bg-surface-subtle disabled:opacity-60"
                  >
                    Save project only
                  </button>
                ) : null}
                <button
                  type="submit"
                  disabled={scanBusy}
                  className="px-3 py-1.5 rounded bg-primary text-primary-ink font-medium disabled:opacity-60"
                >
                  {scanBusy ? "Scanning..." : newProjName.trim() ? "Add & scan" : "Start scan"}
                </button>
              </div>
            </form>
          </div>
        </div>
      ) : null}

      {/* Command Palette (Ctrl+K) */}
      {cmdOpen ? (
        <div className="fixed inset-0 z-50 bg-black/40 flex items-start justify-center pt-20 p-4" role="dialog" aria-modal="true">
          <div className="w-full max-w-lg rounded-card border border-border bg-surface overflow-hidden">
            <div className="flex items-center px-3 border-b border-border">
              <Command className="h-4 w-4 text-ink-muted mr-2" />
              <input
                autoFocus
                value={cmdQuery}
                onChange={(e) => setCmdQuery(e.target.value)}
                placeholder="Navigate workbench pages..."
                className="w-full py-2.5 bg-transparent text-sm focus:outline-none"
              />
              <button onClick={() => setCmdOpen(false)} aria-label="Close palette">
                <X className="h-4 w-4 text-ink-muted" />
              </button>
            </div>
            <div className="p-2 max-h-72 overflow-y-auto divide-y divide-border/50">
              {NAV_ITEMS.filter((i) => i.label.toLowerCase().includes(cmdQuery.toLowerCase())).map((item) => (
                <button
                  key={item.href}
                  onClick={() => {
                    setCmdOpen(false);
                    router.push(item.href);
                  }}
                  className="w-full text-left px-3 py-2 text-xs hover:bg-surface-subtle rounded flex items-center justify-between"
                >
                  <span className="font-medium">{item.label}</span>
                  <span className="font-mono text-ink-muted">{item.href}</span>
                </button>
              ))}
            </div>
          </div>
        </div>
      ) : null}

      {/* Global Security Copilot Slide-Over Drawer */}
      {copilotOpen ? (
        <div className="fixed inset-y-0 right-0 z-50 w-96 border-l border-border bg-surface p-4 flex flex-col shadow-lg">
          <div className="flex items-center justify-between pb-3 border-b border-border">
            <div className="flex items-center gap-2 text-sm font-semibold">
              <Bot className="h-4 w-4 text-signal-ai" />
              <span>Security Copilot</span>
            </div>
            <button onClick={() => setCopilotOpen(false)} aria-label="Close copilot">
              <X className="h-4 w-4 text-ink-muted" />
            </button>
          </div>
          <div className="flex-1 overflow-y-auto py-3">
            {copilotReply ? (
              <pre className="whitespace-pre-wrap rounded border border-border bg-paper p-3 text-xs font-mono">
                {copilotReply}
              </pre>
            ) : (
              <p className="text-xs text-ink-muted">
                Ask questions about open risks, prioritization quadrants, or remediation patches in the active project.
              </p>
            )}
          </div>
          <div className="pt-3 border-t border-border space-y-2">
            <textarea
              rows={3}
              value={copilotQuery}
              onChange={(e) => setCopilotQuery(e.target.value)}
              className="w-full rounded border border-border bg-paper p-2 text-xs"
            />
            <button
              type="button"
              onClick={askCopilot}
              className="w-full rounded bg-primary text-primary-ink py-1.5 text-xs font-medium"
            >
              Ask Copilot
            </button>
          </div>
        </div>
      ) : null}
    </div>
  );
}
