"use client";

import React, { useEffect, useState } from "react";
import { AppShell } from "@/components/AppShell";
import { apiFetch } from "@/lib/api";

interface UserEntry {
  id: string;
  username: string;
  email: string;
  role: string;
  assigned_projects: string[];
}

export default function SettingsAdminPage() {
  const [users, setUsers] = useState<UserEntry[]>([]);
  const [oidc, setOidc] = useState<{ enabled: boolean; issuer: string; client_id: string } | null>(null);
  const [uname, setUname] = useState("");
  const [uemail, setUemail] = useState("");
  const [upass, setUpass] = useState("");
  const [urole, setUrole] = useState("developer");
  const [msg, setMsg] = useState<string | null>(null);

  const load = () => {
    apiFetch<UserEntry[]>("/auth/users").then(setUsers).catch(() => {});
    apiFetch<{ enabled: boolean; issuer: string; client_id: string }>("/auth/oidc/config").then(setOidc).catch(() => {});
  };

  useEffect(() => {
    load();
  }, []);

  const createUser = async (e: React.FormEvent) => {
    e.preventDefault();
    setMsg(null);
    try {
      await apiFetch("/auth/users", {
        method: "POST",
        body: JSON.stringify({ username: uname, email: uemail, password: upass, role: urole }),
      });
      setMsg(`Created user '${uname}' with role '${urole}'.`);
      setUname("");
      setUemail("");
      setUpass("");
      load();
    } catch (err) {
      setMsg(err instanceof Error ? err.message : "Requires Admin role");
    }
  };

  const updateUserRole = async (userId: string, nextRole: string) => {
    setMsg(null);
    try {
      await apiFetch(`/auth/users/${userId}`, {
        method: "PATCH",
        body: JSON.stringify({ role: nextRole }),
      });
      setMsg(`Updated user RBAC role to '${nextRole}'.`);
      load();
    } catch (err) {
      setMsg(err instanceof Error ? err.message : "Failed to update role");
    }
  };

  return (
    <AppShell title="Settings, OIDC SSO & RBAC Users">
      {msg ? <div className="mb-4 rounded-card border border-primary/40 bg-primary/10 px-4 py-2 text-xs text-primary">{msg}</div> : null}

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        <form onSubmit={createUser} className="rounded-card border border-border bg-surface p-4 space-y-3 text-xs">
          <h2 className="text-sm font-semibold">Add platform user</h2>
          <input value={uname} onChange={(e) => setUname(e.target.value)} required placeholder="Username" className="w-full rounded border border-border bg-paper px-2.5 py-1.5" />
          <input type="email" value={uemail} onChange={(e) => setUemail(e.target.value)} required placeholder="Email (matches git author email)" className="w-full rounded border border-border bg-paper px-2.5 py-1.5" />
          <input type="password" value={upass} onChange={(e) => setUpass(e.target.value)} required minLength={8} placeholder="Password (min 8 chars)" className="w-full rounded border border-border bg-paper px-2.5 py-1.5" />
          <select value={urole} onChange={(e) => setUrole(e.target.value)} className="w-full rounded border border-border bg-paper px-2.5 py-1.5">
            <option value="developer">Developer (project/author scoped)</option>
            <option value="secops">SecOps Engineer (triage & safety override)</option>
            <option value="auditor">Auditor (read-only compliance)</option>
            <option value="admin">Admin</option>
          </select>
          <button type="submit" className="w-full py-1.5 rounded bg-primary text-primary-ink font-medium">
            Create user
          </button>

          <div className="pt-3 border-t border-border">
            <div className="font-semibold mb-1">OIDC SSO Status</div>
            <div className="font-mono text-ink-muted">
              Enabled: {oidc ? String(oidc.enabled) : "—"} {oidc?.issuer ? `· ${oidc.issuer}` : ""}
            </div>
          </div>
        </form>

        <div className="lg:col-span-2 rounded-card border border-border bg-surface p-4">
          <h2 className="text-sm font-semibold mb-3">Registered users & RLS scope ({users.length})</h2>
          <table className="w-full text-xs">
            <thead>
              <tr className="border-b border-border text-left text-ink-muted">
                <th className="py-2 pr-3">Username</th>
                <th className="py-2 px-3">Email</th>
                <th className="py-2 px-3">Role</th>
                <th className="py-2 pl-3">Projects</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-border font-mono">
              {users.map((u) => (
                <tr key={u.id}>
                  <td className="py-2 pr-3 font-semibold">{u.username}</td>
                  <td className="py-2 px-3">{u.email}</td>
                  <td className="py-2 px-3">
                    <select
                      aria-label={`Role for ${u.username}`}
                      value={u.role}
                      onChange={(e) => updateUserRole(u.id, e.target.value)}
                      className="rounded border border-border bg-paper px-1.5 py-0.5 text-xs"
                    >
                      <option value="developer">developer</option>
                      <option value="secops">secops</option>
                      <option value="auditor">auditor</option>
                      <option value="admin">admin</option>
                    </select>
                  </td>
                  <td className="py-2 pl-3 text-ink-muted">{(u.assigned_projects || []).length} assigned</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </AppShell>
  );
}
