"use client";

import React, { useEffect, useState } from "react";
import { AppShell } from "@/components/AppShell";
import { apiFetch } from "@/lib/api";

export default function IntegrationsPage() {
  const [webhooks, setWebhooks] = useState<Record<string, unknown> | null>(null);
  const [auditOk, setAuditOk] = useState<Record<string, unknown> | null>(null);
  const [policy, setPolicy] = useState<Record<string, unknown> | null>(null);

  useEffect(() => {
    apiFetch<Record<string, unknown>>("/integrations/webhooks").then(setWebhooks).catch(() => {});
    apiFetch<Record<string, unknown>>("/audit/verify").then(setAuditOk).catch(() => {});
    apiFetch<Record<string, unknown>>("/policies").then(setPolicy).catch(() => {});
  }, []);

  return (
    <AppShell title="Integrations, Signed Webhooks, Policies & Audit Chain">
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
        <div className="rounded-card border border-border bg-surface p-4">
          <h2 className="text-sm font-semibold mb-2">Webhooks & HMAC Config</h2>
          <pre className="text-xs font-mono bg-paper p-2.5 rounded border border-border overflow-x-auto">
            {JSON.stringify(webhooks || {}, null, 2)}
          </pre>
        </div>
        <div className="rounded-card border border-border bg-surface p-4">
          <h2 className="text-sm font-semibold mb-2">CI Quality Gate Policy</h2>
          <pre className="text-xs font-mono bg-paper p-2.5 rounded border border-border overflow-x-auto">
            {JSON.stringify(policy || {}, null, 2)}
          </pre>
        </div>
        <div className="rounded-card border border-border bg-surface p-4">
          <h2 className="text-sm font-semibold mb-2">Tamper-Evident Audit Log Chain</h2>
          <pre className="text-xs font-mono bg-paper p-2.5 rounded border border-border overflow-x-auto">
            {JSON.stringify(auditOk || {}, null, 2)}
          </pre>
        </div>
      </div>
    </AppShell>
  );
}
