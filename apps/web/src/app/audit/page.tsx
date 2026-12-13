"use client";

import React, { useEffect, useState } from "react";
import { ShieldCheck, ShieldX } from "lucide-react";
import { AppShell } from "@/components/AppShell";
import { apiFetch } from "@/lib/api";

interface AuditEntry {
  id: string;
  event_type: string;
  user: string;
  timestamp: string;
  cryptographic_seal: string;
  details: string;
}

export default function AuditLogPage() {
  const [verify, setVerify] = useState<{ valid: boolean; entries_verified: number; org_id: string } | null>(null);
  const [entries, setEntries] = useState<AuditEntry[]>([]);

  useEffect(() => {
    apiFetch<{ valid: boolean; entries_verified: number; org_id: string }>("/audit/verify").then(setVerify).catch(() => {});
    apiFetch<AuditEntry[]>("/audit?limit=150").then(setEntries).catch(() => {});
  }, []);

  return (
    <AppShell title="Tamper-evident audit log">
      <div className="mb-4 rounded-card border border-border bg-surface p-4 flex items-center justify-between">
        <div className="flex items-center gap-2.5 text-xs">
          {verify?.valid ? (
            <ShieldCheck className="h-5 w-5 text-primary" />
          ) : (
            <ShieldX className="h-5 w-5 text-sev-critical" />
          )}
          <div>
            <div className="font-semibold">
              SHA-256 Hash Chain Integrity: {verify ? (verify.valid ? "VERIFIED INTACT" : "TAMPERING DETECTED") : "Unavailable"}
            </div>
            <div className="text-ink-muted font-mono">
              Org: {verify?.org_id || "—"} · Verified entries: {verify?.entries_verified ?? 0}
            </div>
          </div>
        </div>
      </div>

      <div className="rounded-card border border-border bg-surface p-4 overflow-x-auto">
        <table className="w-full text-xs">
          <thead>
            <tr className="border-b border-border text-left text-ink-muted">
              <th className="py-2 pr-3">Timestamp</th>
              <th className="py-2 px-3">Event</th>
              <th className="py-2 px-3">Actor</th>
              <th className="py-2 px-3">Details</th>
              <th className="py-2 pl-3">Seal</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-border font-mono">
            {entries.map((e) => (
              <tr key={e.id}>
                <td className="py-2 pr-3 text-ink-muted whitespace-nowrap">{e.timestamp}</td>
                <td className="py-2 px-3 text-ink font-semibold">{e.event_type}</td>
                <td className="py-2 px-3">{e.user}</td>
                <td className="py-2 px-3 truncate max-w-xs">{String(e.details)}</td>
                <td className="py-2 pl-3 text-ink-muted">{(e.cryptographic_seal || "").slice(0, 14)}…</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </AppShell>
  );
}
