"use client";

import React, { useEffect, useState } from "react";
import { useRouter } from "next/navigation";
import { apiFetch, setAuthToken } from "@/lib/api";

export default function LoginPage() {
  const router = useRouter();
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [bootstrapMode, setBootstrapMode] = useState(false);
  const [ssoMode, setSsoMode] = useState(false);
  const [ssoEmail, setSsoEmail] = useState("");
  const [oidcCfg, setOidcCfg] = useState<{ enabled: boolean; issuer: string; client_id: string } | null>(null);
  const [email, setEmail] = useState("");
  const [bootstrapToken, setBootstrapToken] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);

  useEffect(() => {
    apiFetch<{ enabled: boolean; issuer: string; client_id: string }>("/auth/oidc/config")
      .then(setOidcCfg)
      .catch(() => {});
  }, []);

  const handleOidcLogin = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setLoading(true);
    try {
      const res = await apiFetch<{ access_token: string }>("/auth/oidc/callback", {
        method: "POST",
        body: JSON.stringify({
          email: ssoEmail,
          subject: `oidc-${ssoEmail}`,
          issuer: oidcCfg?.issuer || "",
        }),
      });
      setAuthToken(res.access_token);
      router.push("/");
    } catch (err) {
      setError(err instanceof Error ? err.message : "OIDC SSO authentication failed");
    } finally {
      setLoading(false);
    }
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setLoading(true);
    try {
      if (bootstrapMode) {
        await apiFetch("/auth/bootstrap", {
          method: "POST",
          body: JSON.stringify({ username, email, password, bootstrap_token: bootstrapToken }),
        });
      }
      const res = await apiFetch<{ access_token: string }>("/auth/login", {
        method: "POST",
        body: JSON.stringify({ username, password }),
      });
      setAuthToken(res.access_token);
      router.push("/");
    } catch (err) {
      setError(err instanceof Error ? err.message : "Authentication failed");
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="min-h-screen bg-paper flex items-center justify-center p-4">
      <div className="w-full max-w-md rounded-card border border-border bg-surface p-6 shadow-sm">
        <div className="flex items-center gap-2.5 mb-5">
          <div className="h-8 w-8 rounded-md bg-primary text-primary-ink flex items-center justify-center font-mono text-xs font-bold">
            SN
          </div>
          <div>
            <h1 className="text-base font-semibold text-ink">Sentinel Nexus</h1>
            <p className="text-xs text-ink-muted">
              {bootstrapMode ? "Initial Organization Admin Bootstrap" : "Sign in to AppSec Workbench"}
            </p>
          </div>
        </div>

        {error ? (
          <div className="mb-4 rounded border border-sev-critical/40 bg-sev-critical/10 px-3 py-2 text-xs text-sev-critical">
            {error}
          </div>
        ) : null}

        {ssoMode ? (
          <form onSubmit={handleOidcLogin} className="space-y-3.5">
            <div className="rounded border border-border bg-paper px-3 py-2 text-xs text-ink-muted">
              Enterprise OIDC Issuer: <span className="font-mono text-ink">{oidcCfg?.issuer || "Configure OIDC_ISSUER in server env"}</span>
            </div>
            <div>
              <label className="block text-xs font-medium text-ink mb-1">Corporate SSO Email</label>
              <input
                type="email"
                value={ssoEmail}
                onChange={(e) => setSsoEmail(e.target.value)}
                required
                className="w-full rounded-md border border-border bg-paper px-3 py-2 text-sm text-ink"
                placeholder="engineer@company.com"
              />
            </div>
            <button
              type="submit"
              disabled={loading}
              className="w-full rounded-md bg-signal-ai text-white py-2 text-sm font-medium hover:opacity-95 disabled:opacity-60"
            >
              {loading ? "Exchanging OIDC token..." : "Sign In via OIDC SSO"}
            </button>
          </form>
        ) : (
        <form onSubmit={handleSubmit} className="space-y-3.5">
          <div>
            <label className="block text-xs font-medium text-ink mb-1">Username</label>
            <input
              value={username}
              onChange={(e) => setUsername(e.target.value)}
              required
              className="w-full rounded-md border border-border bg-paper px-3 py-2 text-sm text-ink focus:outline-none focus:ring-2 focus:ring-primary/40"
              placeholder="your-username"
            />
          </div>

          {bootstrapMode ? (
            <>
              <div>
                <label className="block text-xs font-medium text-ink mb-1">Admin Email</label>
                <input
                  type="email"
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  required
                  className="w-full rounded-md border border-border bg-paper px-3 py-2 text-sm text-ink"
                  placeholder="secops-admin@company.local"
                />
              </div>
              <div>
                <label className="block text-xs font-medium text-ink mb-1">Bootstrap Token (if enabled)</label>
                <input
                  type="password"
                  value={bootstrapToken}
                  onChange={(e) => setBootstrapToken(e.target.value)}
                  className="w-full rounded-md border border-border bg-paper px-3 py-2 text-sm text-ink font-mono"
                  placeholder="LOCAL_ADMIN_BOOTSTRAP_TOKEN"
                />
              </div>
            </>
          ) : null}

          <div>
            <label className="block text-xs font-medium text-ink mb-1">Password</label>
            <input
              type="password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              required
              minLength={bootstrapMode ? 8 : 1}
              className="w-full rounded-md border border-border bg-paper px-3 py-2 text-sm text-ink focus:outline-none focus:ring-2 focus:ring-primary/40"
              placeholder="••••••••"
            />
          </div>

          <button
            type="submit"
            disabled={loading}
            className="w-full rounded-md bg-primary text-primary-ink py-2 text-sm font-medium hover:opacity-95 disabled:opacity-60"
          >
            {loading ? "Authenticating..." : bootstrapMode ? "Bootstrap & Sign In" : "Sign In"}
          </button>
        </form>
        )}

        <div className="mt-4 pt-3 border-t border-border flex flex-wrap items-center justify-between gap-2 text-xs text-ink-muted">
          <div className="flex gap-3">
            <button
              type="button"
              onClick={() => {
                setSsoMode(false);
                setBootstrapMode(!bootstrapMode);
              }}
              className="text-primary hover:underline"
            >
              {bootstrapMode ? "Back to standard login" : "First time setup"}
            </button>
            <button
              type="button"
              onClick={() => {
                setBootstrapMode(false);
                setSsoMode(!ssoMode);
              }}
              className="text-signal-ai hover:underline"
            >
              {ssoMode ? "Use password login" : `OIDC SSO${oidcCfg?.enabled ? " (Ready)" : ""}`}
            </button>
          </div>
          <span className="font-mono">JWT HS256</span>
        </div>
      </div>
    </div>
  );
}
