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
  const [ssoProvider, setSsoProvider] = useState<"oidc" | "saml">("oidc");
  const [ssoEmail, setSsoEmail] = useState("");
  const [samlResponseB64, setSamlResponseB64] = useState("");
  const [oidcCfg, setOidcCfg] = useState<{ enabled: boolean; issuer: string; client_id: string } | null>(null);
  const [samlCfg, setSamlCfg] = useState<{ enabled: boolean; issuer: string; sso_url: string; has_cert: boolean } | null>(null);
  const [email, setEmail] = useState("");
  const [bootstrapToken, setBootstrapToken] = useState("");
  const [totpCode, setTotpCode] = useState("");
  const [showMfaInput, setShowMfaInput] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);

  useEffect(() => {
    apiFetch<{ enabled: boolean; issuer: string; client_id: string }>("/auth/oidc/config")
      .then(setOidcCfg)
      .catch(() => {});
    apiFetch<{ enabled: boolean; issuer: string; sso_url: string; has_cert: boolean }>("/auth/saml/config")
      .then(setSamlCfg)
      .catch(() => {});
  }, []);

  const handleSamlLogin = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setLoading(true);
    try {
      const res = await apiFetch<{ access_token: string }>("/auth/saml/callback", {
        method: "POST",
        body: JSON.stringify({ saml_response: samlResponseB64.trim() }),
      });
      setAuthToken(res.access_token);
      router.push("/");
    } catch (err) {
      setError(err instanceof Error ? err.message : "SAML 2.0 authentication failed");
    } finally {
      setLoading(false);
    }
  };

  const handlePasskeyLogin = async () => {
    setError(null);
    if (!window.PublicKeyCredential || !navigator.credentials?.get) {
      setError("WebAuthn Passkeys require HTTPS / localhost in a WebAuthn-capable browser.");
      return;
    }
    setLoading(true);
    try {
      const begin = await apiFetch<{
        challenge_id: string;
        publicKey: { challenge: string; rpId?: string; allowCredentials?: Array<{ type: PublicKeyCredentialType; id: string }> };
      }>("/auth/passkeys/authenticate/begin", {
        method: "POST",
        body: JSON.stringify({ username: username.trim() || undefined }),
      });
      const dec = (s: string) => Uint8Array.from(atob(s.replace(/-/g, "+").replace(/_/g, "/")), (c) => c.charCodeAt(0));
      const enc = (b: ArrayBuffer) =>
        btoa(String.fromCharCode(...new Uint8Array(b)))
          .replace(/\+/g, "-")
          .replace(/\//g, "_")
          .replace(/=+$/, "");
      const assertion = (await navigator.credentials.get({
        publicKey: {
          ...begin.publicKey,
          challenge: dec(begin.publicKey.challenge),
          allowCredentials: (begin.publicKey.allowCredentials || []).map((c) => ({
            type: "public-key",
            id: dec(c.id),
          })),
        },
      })) as PublicKeyCredential | null;
      if (!assertion) return;
      const resp = assertion.response as AuthenticatorAssertionResponse;
      const done = await apiFetch<{ access_token: string }>("/auth/passkeys/authenticate/finish", {
        method: "POST",
        body: JSON.stringify({
          challenge_id: begin.challenge_id,
          credential_id: assertion.id,
          signature_b64url: enc(resp.signature),
          client_data_b64url: enc(resp.clientDataJSON),
          authenticator_data_b64url: enc(resp.authenticatorData),
        }),
      });
      setAuthToken(done.access_token);
      router.push("/");
    } catch (err) {
      setError(err instanceof Error ? err.message : "Passkey authentication failed");
    } finally {
      setLoading(false);
    }
  };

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
        body: JSON.stringify({
          username,
          password,
          totp_code: totpCode.trim() || undefined,
        }),
      });
      setAuthToken(res.access_token);
      router.push("/");
    } catch (err) {
      const msg = err instanceof Error ? err.message : "Authentication failed";
      if (msg.toLowerCase().includes("totp") || msg.toLowerCase().includes("mfa")) {
        setShowMfaInput(true);
      }
      setError(msg);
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
          <div className="space-y-3.5">
            <div className="flex gap-1.5 text-xs">
              <button
                type="button"
                onClick={() => setSsoProvider("oidc")}
                className={`flex-1 py-1.5 rounded border font-medium ${ssoProvider === "oidc" ? "border-primary bg-primary/10 text-primary" : "border-border text-ink-muted"}`}
              >
                OIDC SSO {oidcCfg?.enabled ? "(Ready)" : ""}
              </button>
              <button
                type="button"
                onClick={() => setSsoProvider("saml")}
                className={`flex-1 py-1.5 rounded border font-medium ${ssoProvider === "saml" ? "border-primary bg-primary/10 text-primary" : "border-border text-ink-muted"}`}
              >
                SAML 2.0 {samlCfg?.enabled ? "(Ready)" : ""}
              </button>
            </div>

            {ssoProvider === "oidc" ? (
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
              <form onSubmit={handleSamlLogin} className="space-y-3.5">
                <div className="rounded border border-border bg-paper px-3 py-2 text-xs text-ink-muted space-y-0.5">
                  <div>SAML IdP Issuer: <span className="font-mono text-ink">{samlCfg?.issuer || "Import IdP XML in Settings"}</span></div>
                  {samlCfg?.sso_url ? <div className="truncate font-mono text-[11px]">SSO URL: {samlCfg.sso_url}</div> : null}
                </div>
                <div>
                  <label className="block text-xs font-medium text-ink mb-1">Base64 SAMLResponse Assertion</label>
                  <textarea
                    rows={3}
                    value={samlResponseB64}
                    onChange={(e) => setSamlResponseB64(e.target.value)}
                    required
                    className="w-full rounded-md border border-border bg-paper px-3 py-2 text-xs font-mono text-ink"
                    placeholder="PHNhbWxwOlJlc3BvbnNlIC4uLg=="
                  />
                </div>
                <button
                  type="submit"
                  disabled={loading}
                  className="w-full rounded-md bg-signal-ai text-white py-2 text-sm font-medium hover:opacity-95 disabled:opacity-60"
                >
                  {loading ? "Verifying SAML Assertion..." : "Sign In via SAML 2.0"}
                </button>
              </form>
            )}
          </div>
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

          {!bootstrapMode && showMfaInput ? (
            <div>
              <label className="block text-xs font-medium text-ink mb-1">6-Digit TOTP MFA Code</label>
              <input
                value={totpCode}
                onChange={(e) => setTotpCode(e.target.value)}
                maxLength={6}
                placeholder="123456"
                className="w-full rounded-md border border-border bg-paper px-3 py-2 text-sm text-ink font-mono"
              />
            </div>
          ) : null}

          <button
            type="submit"
            disabled={loading}
            className="w-full rounded-md bg-primary text-primary-ink py-2 text-sm font-medium hover:opacity-95 disabled:opacity-60"
          >
            {loading ? "Authenticating..." : bootstrapMode ? "Bootstrap & Sign In" : "Sign In"}
          </button>
          {!bootstrapMode ? (
            <button
              type="button"
              onClick={handlePasskeyLogin}
              disabled={loading}
              className="w-full rounded-md border border-border bg-paper py-2 text-xs font-medium text-ink hover:bg-surface-subtle disabled:opacity-60"
            >
              Sign In with Hardware Passkey (WebAuthn / FIDO2)
            </button>
          ) : null}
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
              {ssoMode ? "Use password login" : `Enterprise SSO${oidcCfg?.enabled || samlCfg?.enabled ? " (Ready)" : ""}`}
            </button>
          </div>
          <span className="font-mono">JWT HS256</span>
        </div>
      </div>
    </div>
  );
}
