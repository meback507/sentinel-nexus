"use client";

import React, { useState } from "react";
import { AppShell } from "@/components/AppShell";
import { apiFetch } from "@/lib/api";

export default function CopilotPlaygroundPage() {
  const [query, setQuery] = useState("Summarize top remediation priorities");
  const [answer, setAnswer] = useState<string>("");
  const [code, setCode] = useState("import os\nos.system(user_input)");
  const [playResult, setPlayResult] = useState<string>("");

  const askCopilot = async () => {
    const res = await apiFetch<Record<string, unknown>>("/copilot/chat", {
      method: "POST",
      body: JSON.stringify({ query }),
    });
    setAnswer(JSON.stringify(res, null, 2));
  };

  const runPlayground = async () => {
    const res = await apiFetch<Record<string, unknown>>("/runtime/playground", {
      method: "POST",
      body: JSON.stringify({ code, language: "python" }),
    });
    setPlayResult(JSON.stringify(res, null, 2));
  };

  return (
    <AppShell title="Security Copilot & AppSec Sandbox Playground">
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="rounded-card border border-border bg-surface p-4 space-y-3">
          <h2 className="text-sm font-semibold">Security Copilot</h2>
          <input
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            className="w-full rounded border border-border bg-paper px-3 py-2 text-xs"
          />
          <button onClick={askCopilot} className="px-3 py-1.5 rounded bg-primary text-primary-ink text-xs font-medium">
            Ask Copilot
          </button>
          {answer ? (
            <pre className="rounded border border-border bg-paper p-3 text-xs font-mono overflow-x-auto max-h-72">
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
