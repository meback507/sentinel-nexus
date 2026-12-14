"use client";

import React, { useState } from "react";
import { AppShell } from "@/components/AppShell";
import { apiFetch } from "@/lib/api";

export default function CopilotPlaygroundPage() {
  const [query, setQuery] = useState("How do I resolve the highest severity vulnerabilities in this project?");
  const [answer, setAnswer] = useState<string>("");
  const [answerMeta, setAnswerMeta] = useState<string>("");
  const [code, setCode] = useState("import os\nos.system(user_input)");
  const [playResult, setPlayResult] = useState<string>("");

  const askCopilot = async () => {
    setAnswer("Generating remediation guidance...");
    setAnswerMeta("");
    try {
      const pid = window.localStorage.getItem("nexus_project_id") || undefined;
      const res = await apiFetch<{ reply?: string; provider?: string; model?: string }>("/copilot/chat", {
        method: "POST",
        body: JSON.stringify({ query, project_id: pid }),
      });
      setAnswer(res.reply || JSON.stringify(res, null, 2));
      if (res.provider && res.model) {
        setAnswerMeta(`${res.provider} · ${res.model}`);
      }
    } catch (e) {
      setAnswer(e instanceof Error ? e.message : "Copilot query failed");
    }
  };

  const runPlayground = async () => {
    try {
      const res = await apiFetch<Record<string, unknown>>("/runtime/playground", {
        method: "POST",
        body: JSON.stringify({ code, language: "python" }),
      });
      setPlayResult(JSON.stringify(res, null, 2));
    } catch (e) {
      setPlayResult(e instanceof Error ? e.message : "Playground scan failed");
    }
  };

  return (
    <AppShell title="Security Copilot & AppSec Sandbox Playground">
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="rounded-card border border-border bg-surface p-4 space-y-3">
          <div className="flex items-center justify-between gap-2">
            <h2 className="text-sm font-semibold">Security Copilot</h2>
            {answerMeta ? (
              <span className="rounded border border-signal-ai/40 bg-signal-ai/10 px-2 py-0.5 text-[10px] font-mono text-signal-ai">
                {answerMeta}
              </span>
            ) : null}
          </div>
          <input
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            className="w-full rounded border border-border bg-paper px-3 py-2 text-xs"
          />
          <button onClick={askCopilot} className="px-3 py-1.5 rounded bg-primary text-primary-ink text-xs font-medium">
            Ask Copilot
          </button>
          {answer ? (
            <pre className="whitespace-pre-wrap rounded border border-border bg-paper p-3 text-xs font-mono overflow-x-auto max-h-72">
              {answer}
            </pre>
          ) : null}
        </div>

        <div className="rounded-card border border-border bg-surface p-4 space-y-3">
          <h2 className="text-sm font-semibold">AppSec Live Code Sandbox</h2>
          <textarea
            rows={5}
            value={code}
            onChange={(e) => setCode(e.target.value)}
            className="w-full rounded border border-border bg-paper p-3 text-xs font-mono"
          />
          <button
            onClick={runPlayground}
            className="px-3 py-1.5 rounded border border-border text-xs font-medium hover:bg-surface-subtle"
          >
            Scan Snippet Live
          </button>
          {playResult ? (
            <pre className="rounded border border-border bg-paper p-3 text-xs font-mono overflow-x-auto max-h-72">
              {playResult}
            </pre>
          ) : null}
        </div>
      </div>
    </AppShell>
  );
}
