export interface FindingItem {
  id: string;
  project_id: string;
  scan_id: string;
  fingerprint: string;
  type: string;
  rule_id?: string;
  title: string;
  description?: string;
  remediation?: string;
  language?: string;
  file_path: string;
  line_start: number;
  line_end: number;
  code_snippet?: string;
  severity: "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "INFO";
  status: string;
  cwe_id?: string;
  cve_id?: string;
  cvss_score: number;
  epss_score: number;
  composite_risk_score: number;
  quadrant: "Q1" | "Q2" | "Q3" | "Q4" | "ACT_NOW" | "CRITICAL_PATCH" | "OPPORTUNISTIC" | "ROUTINE" | string;
  urgency: string;
  sla_days: number;
  cisa_kev?: boolean | number;
  author_name?: string;
  author_email?: string;
  jira_key?: string;
  zammad_id?: string;
  standards?: string[];
  nexus_score?: {
    fp_prob?: number;
    fp_decision?: string;
    fp_model_version?: string;
    fp_explanation_json?: Array<[string, number]> | Record<string, number>;
    breach_prob?: number;
    forecast_basis?: string;
    forecast_ci_low?: number;
    forecast_ci_high?: number;
    epss_version?: string;
  };
  triage_events?: Array<{
    id: string;
    actor_type: string;
    actor_id?: string;
    old_status: string;
    new_status: string;
    reason?: string;
    evidence?: Array<{ file_path: string; line: number; note?: string }>;
    created_at: string;
  }>;
  variants?: Array<{
    id: string;
    file_path: string;
    start_line: number;
    end_line: number;
    match_tier: string;
    similarity: number;
    confirmed?: number | boolean | null;
  }>;
  ai_confidence_score?: number;
  ai_confidence_label?: string;
  ai_confidence_rationale?: string;
  proposed_patches?: Array<{
    id: string;
    unified_diff: string;
    explanation: string;
  }>;
}

export interface ProjectItem {
  id: string;
  name: string;
  description?: string;
  git_url?: string;
  git_branch?: string;
  llm_policy?: string;
  criticality?: number;
  exposure?: string;
  last_scanned?: string;
  risk_score: number;
}

export interface ScanItem {
  id: string;
  project_id: string;
  project_name: string;
  scan_type: string;
  status: string;
  started_at: string;
  completed_at?: string;
  total_findings: number;
  critical_count: number;
  high_count: number;
  medium_count: number;
  low_count: number;
  composite_risk_score: number;
  pipeline_details?: {
    languages?: string[];
    variants_discovered?: number;
    triaged_count?: number;
    patches_proposed?: number;
    stage_timings_ms?: Record<string, number>;
  };
}

export function getApiOrigin(): string {
  if (process.env.NEXT_PUBLIC_API_BASE_URL) {
    return process.env.NEXT_PUBLIC_API_BASE_URL;
  }
  if (typeof window !== "undefined" && window.location.port === "3000") {
    return "http://127.0.0.1:8000";
  }
  return "";
}

export function getAuthToken(): string | null {
  if (typeof window === "undefined") return null;
  return window.localStorage.getItem("nexus_token");
}

export function setAuthToken(token: string | null): void {
  if (typeof window === "undefined") return;
  if (token) {
    window.localStorage.setItem("nexus_token", token);
  } else {
    window.localStorage.removeItem("nexus_token");
  }
}

export async function apiFetch<T>(path: string, init: RequestInit = {}): Promise<T> {
  const token = getAuthToken();
  const headers = new Headers(init.headers);
  if (!headers.has("Content-Type") && init.body) {
    headers.set("Content-Type", "application/json");
  }
  if (token) {
    headers.set("Authorization", `Bearer ${token}`);
  }
  const resp = await fetch(`${getApiOrigin()}/api/v1${path}`, { ...init, headers });
  if (resp.status === 401 && typeof window !== "undefined" && !window.location.pathname.startsWith("/login")) {
    setAuthToken(null);
  }
  if (!resp.ok) {
    const errText = await resp.text();
    throw new Error(errText || `HTTP ${resp.status}`);
  }
  return resp.json() as Promise<T>;
}
