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

interface LLMConfigState {
  provider: string;
  model: string;
  endpoint_url: string;
  monthly_budget_usd: number;
  redact_secrets: boolean;
  default_policy: string;
  has_api_key: boolean;
  api_key_masked: string;
  active_runtime_provider: string;
}

const PROVIDER_DEFAULTS: Record<string, { model: string; endpoint: string; policy: string }> = {
  none: { model: "deterministic-remediator", endpoint: "", policy: "none" },
  ollama: { model: "qwen2.5-coder:7b", endpoint: "http://host.docker.internal:11434/v1", policy: "local_only" },
  vllm: { model: "Qwen/Qwen2.5-Coder-7B-Instruct", endpoint: "http://127.0.0.1:8001/v1", policy: "local_only" },
  openai: { model: "gpt-4o-mini", endpoint: "https://api.openai.com/v1", policy: "external_ok" },
  anthropic: { model: "claude-3-5-sonnet-latest", endpoint: "https://api.anthropic.com/v1/messages", policy: "external_ok" },
  gemini: { model: "gemini-2.0-flash", endpoint: "", policy: "external_ok" },
};

export default function SettingsAdminPage() {
  const [users, setUsers] = useState<UserEntry[]>([]);
  const [oidc, setOidc] = useState<{ enabled: boolean; issuer: string; client_id: string } | null>(null);
  const [uname, setUname] = useState("");
  const [uemail, setUemail] = useState("");
  const [upass, setUpass] = useState("");
  const [urole, setUrole] = useState("developer");
  const [msg, setMsg] = useState<string | null>(null);

  // LLM Provider integration form
  const [llmProvider, setLlmProvider] = useState("none");
  const [llmModel, setLlmModel] = useState("qwen2.5-coder:7b");
  const [llmEndpoint, setLlmEndpoint] = useState("");
  const [llmApiKey, setLlmApiKey] = useState("");
  const [llmMaskedKey, setLlmMaskedKey] = useState("");
  const [llmHasKey, setLlmHasKey] = useState(false);
  const [llmBudget, setLlmBudget] = useState("50");
  const [llmRedact, setLlmRedact] = useState(true);
  const [llmPolicy, setLlmPolicy] = useState("local_only");
  const [llmActive, setLlmActive] = useState("none");
  const [llmStatus, setLlmStatus] = useState<{ ok: boolean; text: string } | null>(null);
  const [llmBusy, setLlmBusy] = useState(false);

  // Scoped Service API Tokens & TOTP MFA
  const [apiTokens, setApiTokens] = useState<Array<{ id: string; name: string; token_prefix: string; role: string; expires_at: string; revoked_at?: string | null }>>([]);
  const [tokName, setTokName] = useState("");
  const [tokRole, setTokRole] = useState("developer");
  const [issuedToken, setIssuedToken] = useState<string | null>(null);
  const [mfaEnabled, setMfaEnabled] = useState(false);
  const [mfaEnroll, setMfaEnroll] = useState<{ secret: string; otpauth_uri: string } | null>(null);
  const [mfaCode, setMfaCode] = useState("");
  const [samlCfg, setSamlCfg] = useState<{ enabled: boolean; issuer: string; sso_url: string; has_cert: boolean } | null>(null);
  const [samlUrl, setSamlUrl] = useState("");
  const [samlXml, setSamlXml] = useState("");
  const [passkeys, setPasskeys] = useState<Array<{ id: string; credential_id: string; label: string; sign_count: number; created_at: string }>>([]);
  const [pkLabel, setPkLabel] = useState("YubiKey / Platform Passkey");
  const [scimGroups, setScimGroups] = useState<Array<{ id: string; displayName: string; mapped_role: string; project_ids: string[]; members: Array<{ email: string }> }>>([]);
  const [scimName, setScimName] = useState("");
  const [scimRole, setScimRole] = useState("secops");
  const [scimProjects, setScimProjects] = useState("");
  const [scimMembers, setScimMembers] = useState("");

  const load = () => {
    apiFetch<UserEntry[]>("/auth/users").then(setUsers).catch(() => {});
    apiFetch<{ enabled: boolean; issuer: string; client_id: string }>("/auth/oidc/config").then(setOidc).catch(() => {});
    apiFetch<{ enabled: boolean; issuer: string; sso_url: string; has_cert: boolean }>("/auth/saml/config")
      .then(setSamlCfg)
      .catch(() => {});
    apiFetch<Array<{ id: string; credential_id: string; label: string; sign_count: number; created_at: string }>>("/auth/passkeys")
      .then(setPasskeys)
      .catch(() => {});
    apiFetch<{ Resources?: Array<{ id: string; displayName: string; mapped_role: string; project_ids: string[]; members: Array<{ email: string }> }> }>("/auth/scim/v2/Groups")
      .then((g) => setScimGroups(g.Resources || []))
      .catch(() => {});
    apiFetch<Array<{ id: string; name: string; token_prefix: string; role: string; expires_at: string; revoked_at?: string | null }>>("/auth/tokens")
      .then(setApiTokens)
      .catch(() => {});
    apiFetch<{ mfa_enabled: boolean }>("/auth/mfa/status")
      .then((m) => setMfaEnabled(Boolean(m.mfa_enabled)))
      .catch(() => {});
    apiFetch<LLMConfigState>("/integrations/llm")
      .then((c) => {
        setLlmProvider(c.provider || "none");
        setLlmModel(c.model || "qwen2.5-coder:7b");
        setLlmEndpoint(c.endpoint_url || "");
        setLlmMaskedKey(c.api_key_masked || "");
        setLlmHasKey(Boolean(c.has_api_key));
        setLlmBudget(String(c.monthly_budget_usd ?? 50));
        setLlmRedact(Boolean(c.redact_secrets));
        setLlmPolicy(c.default_policy || "local_only");
        setLlmActive(c.active_runtime_provider || c.provider || "none");
      })
      .catch(() => {});
  };

  useEffect(() => {
    load();
  }, []);

  const handleProviderChange = (nextProv: string) => {
    setLlmProvider(nextProv);
    const preset = PROVIDER_DEFAULTS[nextProv];
    if (preset) {
      setLlmModel(preset.model);
      setLlmEndpoint(preset.endpoint);
      setLlmPolicy(preset.policy);
    }
    setLlmStatus(null);
  };

  const testLlm = async () => {
    setLlmBusy(true);
    setLlmStatus(null);
    try {
      const res = await apiFetch<{ success: boolean; message: string }>("/integrations/llm/test", {
        method: "POST",
        body: JSON.stringify({
          provider: llmProvider,
          model: llmModel,
          endpoint_url: llmEndpoint,
          api_key: llmApiKey,
          keep_existing_key: true,
        }),
      });
      setLlmStatus({ ok: res.success, text: res.message });
    } catch (err) {
      setLlmStatus({ ok: false, text: err instanceof Error ? err.message : "Test connection failed (Admin/SecOps required)" });
    } finally {
      setLlmBusy(false);
    }
  };

  const saveLlm = async (e: React.FormEvent) => {
    e.preventDefault();
    setLlmBusy(true);
    setLlmStatus(null);
    try {
      const res = await apiFetch<{
        saved: boolean;
        provider: string;
        model: string;
        default_policy: string;
        has_api_key: boolean;
        api_key_masked: string;
      }>("/integrations/llm", {
        method: "PUT",
        body: JSON.stringify({
          provider: llmProvider,
          model: llmModel,
          endpoint_url: llmEndpoint,
          api_key: llmApiKey,
          keep_existing_key: true,
          monthly_budget_usd: Number(llmBudget) || 50,
          redact_secrets: llmRedact,
          default_policy: llmPolicy,
        }),
      });
      setLlmApiKey("");
      setLlmHasKey(res.has_api_key);
      setLlmMaskedKey(res.api_key_masked || "");
      setLlmActive(res.provider);
      setLlmStatus({
        ok: true,
        text: `Activated '${res.provider}' (${res.model}, policy=${res.default_policy}). Ready for Findings → Propose Fix, Fixes & Copilot.`,
      });
    } catch (err) {
      setLlmStatus({ ok: false, text: err instanceof Error ? err.message : "Failed to save LLM config" });
    } finally {
      setLlmBusy(false);
    }
  };

  const createServiceToken = async (e: React.FormEvent) => {
    e.preventDefault();
    setMsg(null);
    setIssuedToken(null);
    try {
      const res = await apiFetch<{ token: string; name: string }>("/auth/tokens", {
        method: "POST",
        body: JSON.stringify({ name: tokName || "CI / IDE Token", role: tokRole, expires_days: 90 }),
      });
      setIssuedToken(res.token);
      setTokName("");
      load();
    } catch (err) {
      setMsg(err instanceof Error ? err.message : "Failed to issue API token");
    }
  };

  const revokeServiceToken = async (id: string) => {
    try {
      await apiFetch(`/auth/tokens/${id}`, { method: "DELETE" });
      load();
    } catch (err) {
      setMsg(err instanceof Error ? err.message : "Revoke failed");
    }
  };

  const startMfaEnroll = async () => {
    setMsg(null);
    try {
      const res = await apiFetch<{ secret: string; otpauth_uri: string }>("/auth/mfa/enroll", { method: "POST" });
      setMfaEnroll(res);
    } catch (err) {
      setMsg(err instanceof Error ? err.message : "MFA enrollment failed");
    }
  };

  const activateMfa = async (e: React.FormEvent) => {
    e.preventDefault();
    setMsg(null);
    try {
      await apiFetch("/auth/mfa/verify", { method: "POST", body: JSON.stringify({ code: mfaCode }) });
      setMfaEnabled(true);
      setMfaEnroll(null);
      setMfaCode("");
      setMsg("TOTP Multi-Factor Authentication activated.");
    } catch (err) {
      setMsg(err instanceof Error ? err.message : "Invalid TOTP verification code");
    }
  };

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

  const importSamlMetadata = async (e: React.FormEvent) => {
    e.preventDefault();
    setMsg(null);
    try {
      const res = await apiFetch<{ entity_id: string; sso_url: string; has_cert: boolean }>("/auth/saml/metadata", {
        method: "POST",
        body: JSON.stringify({
          metadata_url: samlUrl.trim() || undefined,
          metadata_xml: samlXml.trim() || undefined,
        }),
      });
      setSamlXml("");
      setMsg(`Imported SAML IdP metadata for EntityID '${res.entity_id}' (cert=${res.has_cert}).`);
      load();
    } catch (err) {
      setMsg(err instanceof Error ? err.message : "SAML metadata import failed");
    }
  };

  const toB64u = (buf: ArrayBuffer) =>
    btoa(String.fromCharCode(...new Uint8Array(buf)))
      .replace(/\+/g, "-")
      .replace(/\//g, "_")
      .replace(/=+$/, "");

  const registerPasskey = async () => {
    setMsg(null);
    if (!window.PublicKeyCredential || !navigator.credentials?.create) {
      setMsg("WebAuthn hardware passkeys require HTTPS / localhost in a WebAuthn-capable browser.");
      return;
    }
    try {
      const begin = await apiFetch<{
        challenge_id: string;
        publicKey: { challenge: string; rp: PublicKeyCredentialRpEntity; user: { id: string; name: string; displayName: string }; pubKeyCredParams: PublicKeyCredentialParameters[] };
      }>("/auth/passkeys/register/begin", { method: "POST", body: JSON.stringify({ label: pkLabel }) });

      const dec = (s: string) => Uint8Array.from(atob(s.replace(/-/g, "+").replace(/_/g, "/")), (c) => c.charCodeAt(0));
      const cred = (await navigator.credentials.create({
        publicKey: {
          ...begin.publicKey,
          challenge: dec(begin.publicKey.challenge),
          user: { ...begin.publicKey.user, id: dec(begin.publicKey.user.id) },
        },
      })) as PublicKeyCredential | null;
      if (!cred) return;
      const att = cred.response as AuthenticatorAttestationResponse & { getPublicKey?: () => ArrayBuffer | null };
      const spki = att.getPublicKey ? att.getPublicKey() : null;
      if (!spki) {
        setMsg("Browser did not expose SPKI key directly; use API passkey enrollment endpoint.");
        return;
      }
      await apiFetch("/auth/passkeys/register/finish", {
        method: "POST",
        body: JSON.stringify({
          challenge_id: begin.challenge_id,
          credential_id: cred.id,
          label: pkLabel,
          spki_b64url: toB64u(spki),
        }),
      });
      setMsg(`Registered FIDO2 Passkey '${pkLabel}'.`);
      load();
    } catch (err) {
      setMsg(err instanceof Error ? err.message : "Passkey registration cancelled or failed");
    }
  };

  const deletePasskey = async (id: string) => {
    await apiFetch(`/auth/passkeys/${id}`, { method: "DELETE" });
    load();
  };

  const syncScimGroup = async (e: React.FormEvent) => {
    e.preventDefault();
    setMsg(null);
    try {
      await apiFetch("/auth/scim/v2/Groups", {
        method: "POST",
        body: JSON.stringify({
          displayName: scimName,
          mappedRole: scimRole,
          projectIds: scimProjects.split(",").map((s) => s.trim()).filter(Boolean),
          members: scimMembers
            .split(",")
            .map((s) => s.trim())
            .filter(Boolean)
            .map((email) => ({ email, value: email })),
        }),
      });
      setScimName("");
      setScimMembers("");
      setMsg(`Synced SCIM 2.0 group '${scimName}' → RBAC role '${scimRole}'.`);
      load();
    } catch (err) {
      setMsg(err instanceof Error ? err.message : "SCIM group sync failed");
    }
  };

  return (
    <AppShell title="Settings, LLM Integration, OIDC SSO & RBAC Users">
      {msg ? <div className="mb-4 rounded-card border border-primary/40 bg-primary/10 px-4 py-2 text-xs text-primary">{msg}</div> : null}

      {/* LLM Provider Integration Panel */}
      <form onSubmit={saveLlm} className="mb-6 rounded-card border border-border bg-surface p-5 space-y-4">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 border-b border-border pb-3">
          <div>
            <h2 className="text-sm font-semibold">LLM Remediation &amp; Security Copilot Integration</h2>
            <p className="text-xs text-ink-muted">
              Connect OpenAI, Anthropic, Google Gemini, or local Ollama/vLLM to generate code fixes, root-cause guidance, and Copilot answers. Secrets are Vault-sealed at rest and redacted before prompts leave the server.
            </p>
          </div>
          <span className="shrink-0 rounded border border-border bg-paper px-2.5 py-1 text-[11px] font-mono">
            Active: <strong className="text-primary">{llmActive}</strong>
          </span>
        </div>

        {llmStatus ? (
          <div
            role="status"
            className={`rounded border px-3 py-2 text-xs ${
              llmStatus.ok
                ? "border-primary/40 bg-primary/10 text-primary"
                : "border-sev-critical/40 bg-sev-critical/10 text-sev-critical"
            }`}
          >
            {llmStatus.text}
          </div>
        ) : null}

        <div className="grid grid-cols-1 md:grid-cols-3 gap-3 text-xs">
          <div>
            <label className="block font-medium mb-1">Provider</label>
            <select
              aria-label="LLM Provider"
              value={llmProvider}
              onChange={(e) => handleProviderChange(e.target.value)}
              className="w-full rounded border border-border bg-paper px-2.5 py-1.5"
            >
              <option value="none">Built-in Deterministic Only (Offline / No LLM)</option>
              <option value="ollama">Ollama (Local OpenAI-compatible)</option>
              <option value="vllm">vLLM (Self-hosted OpenAI-compatible)</option>
              <option value="openai">OpenAI (Cloud)</option>
              <option value="anthropic">Anthropic Claude (Cloud)</option>
              <option value="gemini">Google Gemini (Cloud)</option>
            </select>
          </div>

          <div>
            <label className="block font-medium mb-1">Model</label>
            <input
              aria-label="LLM Model"
              value={llmModel}
              onChange={(e) => setLlmModel(e.target.value)}
              placeholder="gpt-4o-mini / qwen2.5-coder:7b / gemini-2.0-flash"
              className="w-full rounded border border-border bg-paper px-2.5 py-1.5 font-mono"
            />
          </div>

          <div>
            <label className="block font-medium mb-1">
              API Key {llmHasKey ? <span className="font-mono text-ink-muted">({llmMaskedKey || "saved"})</span> : "(not needed for local Ollama)"}
            </label>
            <input
              type="password"
              aria-label="LLM API Key"
              value={llmApiKey}
              onChange={(e) => setLlmApiKey(e.target.value)}
              placeholder={llmHasKey ? "Leave blank to keep saved key, or paste new key" : "sk-... / AIza..."}
              className="w-full rounded border border-border bg-paper px-2.5 py-1.5 font-mono"
            />
          </div>

          <div>
            <label className="block font-medium mb-1">Endpoint URL (optional override)</label>
            <input
              aria-label="LLM Endpoint URL"
              value={llmEndpoint}
              onChange={(e) => setLlmEndpoint(e.target.value)}
              placeholder="http://host.docker.internal:11434/v1"
              className="w-full rounded border border-border bg-paper px-2.5 py-1.5 font-mono"
            />
          </div>

          <div>
            <label className="block font-medium mb-1">Data Privacy Policy</label>
            <select
              aria-label="LLM Privacy Policy"
              value={llmPolicy}
              onChange={(e) => setLlmPolicy(e.target.value)}
              className="w-full rounded border border-border bg-paper px-2.5 py-1.5"
            >
              <option value="local_only">Local only (Ollama / vLLM only)</option>
              <option value="external_ok">Allow Cloud LLM (with Secret Redactor)</option>
              <option value="none">Disabled (Deterministic fallback)</option>
            </select>
          </div>

          <div>
            <label className="block font-medium mb-1">Monthly Spend Cap (USD)</label>
            <input
              type="number"
              min="0"
              step="1"
              aria-label="Monthly Budget USD"
              value={llmBudget}
              onChange={(e) => setLlmBudget(e.target.value)}
              className="w-full rounded border border-border bg-paper px-2.5 py-1.5 font-mono"
            />
          </div>
        </div>

        <div className="flex flex-wrap items-center justify-between gap-3 pt-1">
          <label className="inline-flex items-center gap-2 text-xs">
            <input
              type="checkbox"
              checked={llmRedact}
              onChange={(e) => setLlmRedact(e.target.checked)}
              className="accent-primary"
            />
            <span>Redact API keys, tokens, DB URIs &amp; PII before sending prompts to LLM</span>
          </label>
          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={testLlm}
              disabled={llmBusy}
              className="px-3 py-1.5 rounded border border-border text-xs font-medium hover:bg-surface-subtle disabled:opacity-60"
            >
              Test Connection
            </button>
            <button
              type="submit"
              disabled={llmBusy}
              className="px-4 py-1.5 rounded bg-primary text-primary-ink text-xs font-medium hover:opacity-95 disabled:opacity-60"
            >
              {llmBusy ? "Working..." : "Save & Activate LLM"}
            </button>
          </div>
        </div>
      </form>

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

      {/* API Tokens & TOTP MFA Controls */}
      <div className="mt-6 grid grid-cols-1 lg:grid-cols-2 gap-6 text-xs">
        <div className="rounded-card border border-border bg-surface p-4 space-y-3">
          <h2 className="text-sm font-semibold">Scoped Service / CI &amp; IDE API Tokens</h2>
          <form onSubmit={createServiceToken} className="flex flex-wrap gap-2">
            <input value={tokName} onChange={(e) => setTokName(e.target.value)} required placeholder="Token label (e.g. GitHub Actions CI)" className="flex-1 min-w-[160px] rounded border border-border bg-paper px-2.5 py-1.5" />
            <select value={tokRole} onChange={(e) => setTokRole(e.target.value)} className="rounded border border-border bg-paper px-2 py-1.5">
              <option value="developer">developer</option>
              <option value="secops">secops</option>
              <option value="auditor">auditor</option>
              <option value="admin">admin</option>
            </select>
            <button type="submit" className="px-3 py-1.5 rounded bg-primary text-primary-ink font-medium">
              Issue Token
            </button>
          </form>
          {issuedToken ? (
            <div className="rounded border border-primary/40 bg-primary/10 p-2.5 font-mono text-[11px] break-all">
              Copy once: <strong>{issuedToken}</strong>
            </div>
          ) : null}
          <div className="divide-y divide-border max-h-40 overflow-y-auto">
            {apiTokens.map((t) => (
              <div key={t.id} className="py-1.5 flex items-center justify-between gap-2">
                <div>
                  <span className="font-medium">{t.name}</span>{" "}
                  <span className="font-mono text-ink-muted">({t.token_prefix}… · {t.role})</span>
                </div>
                {t.revoked_at ? (
                  <span className="text-ink-muted font-mono">revoked</span>
                ) : (
                  <button type="button" onClick={() => revokeServiceToken(t.id)} className="text-sev-critical hover:underline">
                    Revoke
                  </button>
                )}
              </div>
            ))}
          </div>
        </div>

        <div className="rounded-card border border-border bg-surface p-4 space-y-3">
          <div className="flex items-center justify-between">
            <h2 className="text-sm font-semibold">TOTP Multi-Factor Authentication (MFA)</h2>
            <span className={`font-mono px-2 py-0.5 rounded border ${mfaEnabled ? "border-primary/40 text-primary" : "border-border text-ink-muted"}`}>
              {mfaEnabled ? "ENABLED" : "DISABLED"}
            </span>
          </div>
          {!mfaEnabled && !mfaEnroll ? (
            <button type="button" onClick={startMfaEnroll} className="px-3 py-1.5 rounded border border-border hover:bg-surface-subtle font-medium">
              Enroll TOTP Authenticator
            </button>
          ) : null}
          {mfaEnroll ? (
            <form onSubmit={activateMfa} className="space-y-2">
              <div className="rounded border border-border bg-paper p-2.5 font-mono text-[11px] break-all">
                Secret: <strong>{mfaEnroll.secret}</strong>
              </div>
              <div className="flex gap-2">
                <input value={mfaCode} onChange={(e) => setMfaCode(e.target.value)} required maxLength={6} placeholder="6-digit code" className="flex-1 rounded border border-border bg-paper px-2.5 py-1.5 font-mono" />
                <button type="submit" className="px-3 py-1.5 rounded bg-primary text-primary-ink font-medium">
                  Verify &amp; Enable
                </button>
              </div>
            </form>
          ) : null}
        </div>
      </div>

      {/* SAML 2.0 IdP XML Metadata Auto-Import */}
      <form onSubmit={importSamlMetadata} className="mt-6 rounded-card border border-border bg-surface p-4 space-y-3 text-xs">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h2 className="text-sm font-semibold">Enterprise SAML 2.0 IdP XML Metadata Auto-Import</h2>
            <p className="text-ink-muted">
              Import Okta, Microsoft Entra ID, or Ping Identity EntityDescriptor XML (XXE-protected) to auto-configure SAML SSO issuer &amp; X.509 signing cert.
            </p>
          </div>
          <span className={`font-mono px-2 py-0.5 rounded border ${samlCfg?.enabled ? "border-primary/40 text-primary" : "border-border text-ink-muted"}`}>
            {samlCfg?.enabled ? `ACTIVE · ${samlCfg.issuer}` : "NOT CONFIGURED"}
          </span>
        </div>
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-3">
          <div className="space-y-2">
            <input
              type="url"
              value={samlUrl}
              onChange={(e) => setSamlUrl(e.target.value)}
              placeholder="Optional IdP Metadata URL (https://idp.company.com/metadata.xml)"
              className="w-full rounded border border-border bg-paper px-2.5 py-1.5 font-mono"
            />
            {samlCfg?.sso_url ? (
              <div className="rounded border border-border bg-paper px-2.5 py-2 font-mono text-[11px] text-ink-muted">
                SSO Endpoint: {samlCfg.sso_url} · X.509 Cert: {samlCfg.has_cert ? "Pinned" : "Missing"}
              </div>
            ) : null}
          </div>
          <textarea
            rows={4}
            value={samlXml}
            onChange={(e) => setSamlXml(e.target.value)}
            placeholder="Or paste <md:EntityDescriptor entityID='...'> XML metadata here"
            className="w-full rounded border border-border bg-paper px-2.5 py-1.5 font-mono text-[11px]"
          />
        </div>
        <button type="submit" className="px-4 py-1.5 rounded bg-primary text-primary-ink font-medium">
          Import SAML Metadata
        </button>
      </form>

      {/* Wave 6: WebAuthn / FIDO2 Hardware Passkeys & SCIM 2.0 RBAC Sync */}
      <div className="mt-6 grid grid-cols-1 lg:grid-cols-2 gap-6 text-xs">
        <div className="rounded-card border border-border bg-surface p-4 space-y-3">
          <h2 className="text-sm font-semibold">WebAuthn / FIDO2 Hardware Passkeys ({passkeys.length})</h2>
          <p className="text-ink-muted">Register YubiKey or Touch ID passkeys for passwordless login and privileged governance actions.</p>
          <div className="flex gap-2">
            <input value={pkLabel} onChange={(e) => setPkLabel(e.target.value)} placeholder="Passkey label" className="flex-1 rounded border border-border bg-paper px-2.5 py-1.5" />
            <button type="button" onClick={registerPasskey} className="px-3 py-1.5 rounded bg-primary text-primary-ink font-medium">
              Enroll Passkey
            </button>
          </div>
          <div className="divide-y divide-border max-h-40 overflow-y-auto">
            {passkeys.map((pk) => (
              <div key={pk.id} className="py-1.5 flex items-center justify-between gap-2">
                <div>
                  <span className="font-medium">{pk.label}</span>{" "}
                  <span className="font-mono text-ink-muted">(cnt={pk.sign_count})</span>
                </div>
                <button type="button" onClick={() => deletePasskey(pk.id)} className="text-sev-critical hover:underline">
                  Remove
                </button>
              </div>
            ))}
          </div>
        </div>

        <div className="rounded-card border border-border bg-surface p-4 space-y-3">
          <h2 className="text-sm font-semibold">SCIM 2.0 Directory Group → Project RBAC Sync ({scimGroups.length})</h2>
          <form onSubmit={syncScimGroup} className="space-y-2">
            <div className="grid grid-cols-2 gap-2">
              <input value={scimName} onChange={(e) => setScimName(e.target.value)} required placeholder="IdP Group (e.g. secops-team)" className="rounded border border-border bg-paper px-2 py-1.5" />
              <select value={scimRole} onChange={(e) => setScimRole(e.target.value)} className="rounded border border-border bg-paper px-2 py-1.5">
                <option value="secops">secops</option>
                <option value="developer">developer</option>
                <option value="auditor">auditor</option>
                <option value="admin">admin</option>
              </select>
            </div>
            <input value={scimProjects} onChange={(e) => setScimProjects(e.target.value)} placeholder="Project IDs (comma separated)" className="w-full rounded border border-border bg-paper px-2 py-1.5 font-mono" />
            <div className="flex gap-2">
              <input value={scimMembers} onChange={(e) => setScimMembers(e.target.value)} required placeholder="Member emails (alice@acme.com, bob@acme.com)" className="flex-1 rounded border border-border bg-paper px-2 py-1.5" />
              <button type="submit" className="px-3 py-1.5 rounded bg-primary text-primary-ink font-medium">
                Sync Group
              </button>
            </div>
          </form>
          <div className="divide-y divide-border max-h-36 overflow-y-auto">
            {scimGroups.map((g) => (
              <div key={g.id} className="py-1.5 font-mono text-[11px] flex justify-between gap-2">
                <span className="truncate">{g.displayName} → {g.mapped_role}</span>
                <span className="text-ink-muted shrink-0">{(g.members || []).length} users · {(g.project_ids || []).length} projects</span>
              </div>
            ))}
          </div>
        </div>
      </div>
    </AppShell>
  );
}
