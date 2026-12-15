"""Hardened SQLite operational & analytical store for Sentinel Nexus.

Preserves backward compatibility with legacy `SentinelDB` methods while fixing:
- Per-user random 16-byte PBKDF2-HMAC-SHA256 password hashing (plus legacy check)
- Removal of automatic default `admin/admin` seeding on startup
- Proper `subprocess` + `logger` imports in `reconcile_finding_authors`
- Full support for Nexus tables (`finding_scores`, `triage_events`, `variants`,
  `code_vectors`, `learned_rules`, `project_memories`, `incident_links`,
  `model_registry`, hash-chained `audit_logs`).
"""

from __future__ import annotations

import datetime as dt
import hashlib
import hmac
import json
import logging
import os
import secrets
import shutil
import sqlite3
import subprocess
import uuid
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Dict, List, Optional

logger = logging.getLogger("nexus.db")

_PBKDF2_ITERATIONS = 200_000
_LEGACY_STATIC_SALT = "aegis_secure_salt_2026"

BASE_DIR = Path(__file__).resolve().parents[3]
DEFAULT_DB_PATH = str(BASE_DIR / "sentinel_appsec.db")


def hash_password(password: str) -> str:
    """Hash a password with a per-user cryptographic salt using PBKDF2-HMAC-SHA256."""
    salt_hex = secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        bytes.fromhex(salt_hex),
        _PBKDF2_ITERATIONS,
    ).hex()
    return f"pbkdf2_sha256${_PBKDF2_ITERATIONS}${salt_hex}${digest}"


def verify_password(password: str, stored_hash: str) -> bool:
    """Verify password against modern PBKDF2 hashes (or legacy static-salted SHA256 hashes)."""
    if not stored_hash or not password:
        return False
    if stored_hash.startswith("pbkdf2_sha256$"):
        parts = stored_hash.split("$")
        if len(parts) != 4:
            return False
        _, iter_str, salt_hex, expected_hex = parts
        try:
            iterations = int(iter_str)
            salt_bytes = bytes.fromhex(salt_hex)
        except ValueError:
            return False
        digest = hashlib.pbkdf2_hmac(
            "sha256",
            password.encode("utf-8"),
            salt_bytes,
            iterations,
        ).hex()
        return hmac.compare_digest(digest, expected_hex)

    # Legacy fallback verification for existing upgraded SQLite files
    legacy_digest = hashlib.sha256((password + _LEGACY_STATIC_SALT).encode("utf-8")).hexdigest()
    return hmac.compare_digest(legacy_digest, stored_hash)


def compute_finding_fingerprint(project_id: str, f: Dict[str, Any]) -> str:
    """Stable AST/line/rule fingerprint delegating to nexus_parse when available."""
    try:
        from nexus_parse.fingerprint import compute_finding_fingerprint as _parse_fp

        return _parse_fp(
            project_id=project_id,
            rule_id=str(f.get("rule_id") or f.get("type") or "generic"),
            file_path=str(f.get("file_path") or ""),
            snippet=str(f.get("code_snippet") or ""),
            sink_symbol=str(f.get("package_name") or f.get("title") or ""),
            language=str(f.get("language") or "python"),
            package_name=f.get("package_name"),
            cve_id=f.get("cve_id"),
            line_start=int(f.get("line_start") or f.get("start_line") or 1),
            line_end=int(f.get("line_end") or f.get("end_line") or 1),
        )
    except Exception:
        ftype = str(f.get("type") or "sast").lower()
        fpath = str(f.get("file_path") or "").replace("\\", "/")
        if ftype == "sca":
            key = f"{project_id}|sca|{f.get('package_name') or ''}|{f.get('cve_id') or ''}|{fpath}"
        elif ftype in ("secret", "secrets"):
            key = f"{project_id}|secret|{f.get('title') or ''}|{fpath}|{f.get('masked_value') or ''}"
        else:
            snippet = (f.get("code_snippet") or f.get("title") or "").strip()[:120]
            key = f"{project_id}|{ftype}|{f.get('rule_id') or f.get('cwe_id') or f.get('title') or ''}|{fpath}|{snippet}"
        return hashlib.sha256(key.encode("utf-8")).hexdigest()


def parse_date_safely(date_str: Optional[str]) -> Optional[dt.datetime]:
    """Parse ISO strings or YYYY-MM-DD dates into naive UTC-aligned datetime."""
    if not date_str:
        return None
    s = str(date_str).strip()
    if not s or s.lower() == "none":
        return None
    try:
        clean_s = s.replace("Z", "+00:00")
        if "T" in clean_s or len(clean_s) > 10:
            d = dt.datetime.fromisoformat(clean_s)
            if d.tzinfo is not None:
                d = d.astimezone(dt.timezone.utc).replace(tzinfo=None)
            return d
        return dt.datetime.strptime(clean_s[:10], "%Y-%m-%d")
    except Exception:
        return None


def enrich_finding_age(finding: Dict[str, Any], current_time: Optional[dt.datetime] = None) -> Dict[str, Any]:
    """Attach age_days, commit_age_days, introduced_at, and detection_age_days."""
    now = current_time or dt.datetime.now(dt.timezone.utc).replace(tzinfo=None)
    commit_dt = parse_date_safely(finding.get("commit_date"))
    first_seen_dt = parse_date_safely(finding.get("first_seen"))
    last_seen_dt = parse_date_safely(finding.get("last_seen"))

    introduced_dt = commit_dt or first_seen_dt or last_seen_dt or now
    commit_age_days = max(0, (now - introduced_dt).days)
    detection_dt = first_seen_dt or commit_dt or last_seen_dt or now
    detection_age_days = max(0, (now - detection_dt).days)

    finding["age_days"] = commit_age_days
    finding["commit_age_days"] = commit_age_days
    finding["detection_age_days"] = detection_age_days
    finding["introduced_at"] = introduced_dt.isoformat()
    finding["first_seen"] = finding.get("first_seen") or detection_dt.isoformat()
    finding["last_seen"] = finding.get("last_seen") or detection_dt.isoformat()
    return finding


def _json_loads_safe(raw: Any, default: Any) -> Any:
    if raw is None or isinstance(raw, (list, dict)):
        return raw if raw is not None else default
    try:
        return json.loads(raw)
    except Exception:
        return default


class SentinelDB:
    """Thread-safe SQLite database store for Sentinel Nexus & legacy endpoints."""

    def __init__(self, db_path: str | None = None):
        env_path = os.environ.get("SENTINEL_DB_PATH") or os.environ.get("NEXUS_SQLITE_PATH")
        self.db_path = db_path or env_path or DEFAULT_DB_PATH
        parent = os.path.dirname(os.path.abspath(self.db_path))
        if parent:
            os.makedirs(parent, exist_ok=True)
        self._init_schema()
        self._ensure_default_org()

    def _open_connection(self, path: str) -> sqlite3.Connection:
        conn = sqlite3.connect(path, timeout=30.0, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        conn.execute("PRAGMA journal_mode = WAL")
        return conn

    @contextmanager
    def _get_conn(self):
        conn = self._open_connection(self.db_path)
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def get_connection(self) -> sqlite3.Connection:
        return self._open_connection(self.db_path)

    def _init_schema(self) -> None:
        with self._get_conn() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS orgs (
                    id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS users (
                    id TEXT PRIMARY KEY,
                    org_id TEXT DEFAULT 'org_default',
                    username TEXT UNIQUE NOT NULL,
                    email TEXT UNIQUE NOT NULL,
                    password_hash TEXT NOT NULL,
                    role TEXT NOT NULL,
                    external_sub TEXT,
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS projects (
                    id TEXT PRIMARY KEY,
                    org_id TEXT DEFAULT 'org_default',
                    name TEXT NOT NULL,
                    description TEXT,
                    git_url TEXT,
                    git_branch TEXT DEFAULT 'main',
                    git_pat TEXT,
                    llm_policy TEXT DEFAULT 'redacted',
                    criticality REAL DEFAULT 1.0,
                    exposure TEXT DEFAULT 'internal',
                    data_sensitivity TEXT DEFAULT 'internal',
                    created_by TEXT,
                    created_at TEXT NOT NULL,
                    last_scanned TEXT,
                    risk_score REAL DEFAULT 0.0
                );

                CREATE TABLE IF NOT EXISTS project_members (
                    id TEXT PRIMARY KEY,
                    project_id TEXT NOT NULL,
                    user_id TEXT NOT NULL,
                    role TEXT DEFAULT 'member',
                    assigned_at TEXT NOT NULL,
                    UNIQUE(project_id, user_id)
                );
                CREATE INDEX IF NOT EXISTS idx_pm_project ON project_members(project_id);
                CREATE INDEX IF NOT EXISTS idx_pm_user ON project_members(user_id);

                CREATE TABLE IF NOT EXISTS scans (
                    id TEXT PRIMARY KEY,
                    project_id TEXT NOT NULL,
                    project_name TEXT NOT NULL,
                    scan_type TEXT NOT NULL,
                    ref TEXT,
                    commit_sha TEXT,
                    status TEXT NOT NULL,
                    started_at TEXT NOT NULL,
                    completed_at TEXT,
                    total_findings INTEGER DEFAULT 0,
                    critical_count INTEGER DEFAULT 0,
                    high_count INTEGER DEFAULT 0,
                    medium_count INTEGER DEFAULT 0,
                    low_count INTEGER DEFAULT 0,
                    average_cvss REAL DEFAULT 0.0,
                    average_epss REAL DEFAULT 0.0,
                    composite_risk_score REAL DEFAULT 0.0,
                    error_message TEXT,
                    pipeline_details TEXT,
                    FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE CASCADE
                );

                CREATE TABLE IF NOT EXISTS findings (
                    id TEXT PRIMARY KEY,
                    scan_id TEXT NOT NULL,
                    project_id TEXT NOT NULL,
                    type TEXT NOT NULL,
                    detector_id TEXT,
                    title TEXT NOT NULL,
                    description TEXT,
                    remediation TEXT,
                    severity TEXT NOT NULL,
                    cwe_id TEXT,
                    cve_id TEXT,
                    language TEXT,
                    package_name TEXT,
                    installed_version TEXT,
                    fixed_version TEXT,
                    license TEXT,
                    file_path TEXT NOT NULL,
                    line_start INTEGER,
                    line_end INTEGER,
                    code_snippet TEXT,
                    snippet_hash TEXT,
                    cvss_score REAL,
                    cvss_vector TEXT,
                    epss_score REAL,
                    epss_percentile REAL,
                    composite_risk_score REAL,
                    quadrant TEXT,
                    urgency TEXT,
                    sla_days INTEGER,
                    standards TEXT,
                    status TEXT DEFAULT 'open',
                    author_name TEXT DEFAULT 'Unknown',
                    author_email TEXT,
                    commit_hash TEXT,
                    commit_date TEXT,
                    commit_message TEXT,
                    jira_key TEXT,
                    zammad_id TEXT,
                    ticket_assigned_to TEXT,
                    ticket_assigned_email TEXT,
                    first_seen TEXT,
                    last_seen TEXT,
                    fingerprint TEXT,
                    cisa_kev INTEGER DEFAULT 0,
                    cisa_kev_due_date TEXT,
                    ai_confidence_score REAL,
                    ai_confidence_label TEXT,
                    ai_confidence_rationale TEXT,
                    dependency_lag_versions TEXT,
                    reachability_status TEXT DEFAULT 'UNKNOWN',
                    entropy REAL,
                    masked_value TEXT,
                    rule_id TEXT,
                    metadata_json TEXT,
                    FOREIGN KEY (scan_id) REFERENCES scans(id) ON DELETE CASCADE,
                    FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE CASCADE
                );
                CREATE INDEX IF NOT EXISTS idx_findings_project_fp ON findings(project_id, fingerprint);

                CREATE TABLE IF NOT EXISTS finding_scores (
                    finding_id TEXT PRIMARY KEY,
                    cvss REAL DEFAULT 0.0,
                    epss REAL DEFAULT 0.0,
                    epss_percentile REAL DEFAULT 0.0,
                    epss_version TEXT,
                    cisa_kev INTEGER DEFAULT 0,
                    kev_due_date TEXT,
                    reachability TEXT DEFAULT 'unknown',
                    composite_risk REAL DEFAULT 0.0,
                    quadrant TEXT DEFAULT 'Q3',
                    urgency TEXT DEFAULT 'MEDIUM',
                    sla_days INTEGER DEFAULT 30,
                    breach_prob REAL DEFAULT 0.0,
                    forecast_basis TEXT DEFAULT 'prior_only',
                    forecast_ci_low REAL DEFAULT 0.0,
                    forecast_ci_high REAL DEFAULT 1.0,
                    fp_prob REAL DEFAULT 0.0,
                    fp_decision TEXT DEFAULT 'review_queue',
                    fp_model_version TEXT,
                    fp_explanation_json TEXT,
                    triaged_by TEXT,
                    triage_rationale TEXT,
                    updated_at TEXT NOT NULL,
                    FOREIGN KEY (finding_id) REFERENCES findings(id) ON DELETE CASCADE
                );

                CREATE TABLE IF NOT EXISTS triage_events (
                    id TEXT PRIMARY KEY,
                    finding_id TEXT NOT NULL,
                    actor_type TEXT NOT NULL,
                    actor_id TEXT,
                    old_status TEXT NOT NULL,
                    new_status TEXT NOT NULL,
                    reason TEXT,
                    evidence_json TEXT,
                    feature_snapshot_json TEXT,
                    label INTEGER,
                    prompt_version TEXT,
                    created_at TEXT NOT NULL,
                    FOREIGN KEY (finding_id) REFERENCES findings(id) ON DELETE CASCADE
                );

                CREATE TABLE IF NOT EXISTS variants (
                    id TEXT PRIMARY KEY,
                    root_finding_id TEXT NOT NULL,
                    candidate_finding_id TEXT,
                    project_id TEXT NOT NULL,
                    file_path TEXT NOT NULL,
                    start_line INTEGER DEFAULT 1,
                    end_line INTEGER DEFAULT 1,
                    match_tier TEXT NOT NULL,
                    similarity REAL NOT NULL,
                    confirmed INTEGER,
                    reviewer_id TEXT,
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS code_vectors (
                    id TEXT PRIMARY KEY,
                    project_id TEXT NOT NULL,
                    file_path TEXT NOT NULL,
                    symbol_name TEXT,
                    ast_hash TEXT NOT NULL,
                    embedding_json TEXT NOT NULL,
                    snippet_preview TEXT,
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS learned_rules (
                    id TEXT PRIMARY KEY,
                    org_id TEXT DEFAULT 'org_default',
                    project_id TEXT,
                    source_finding_id TEXT,
                    name TEXT NOT NULL,
                    yaml_body TEXT NOT NULL,
                    pattern_regex TEXT,
                    language TEXT DEFAULT 'python',
                    status TEXT DEFAULT 'candidate',
                    precision_eval REAL,
                    created_by TEXT,
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS project_memories (
                    id TEXT PRIMARY KEY,
                    project_id TEXT NOT NULL,
                    kind TEXT NOT NULL,
                    pattern_key TEXT NOT NULL,
                    verdict_summary TEXT NOT NULL,
                    evidence_count INTEGER DEFAULT 1,
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS incident_links (
                    id TEXT PRIMARY KEY,
                    finding_id TEXT,
                    project_id TEXT NOT NULL,
                    cve TEXT,
                    exploited_at TEXT NOT NULL,
                    source TEXT DEFAULT 'manual',
                    incident_ref TEXT,
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS model_registry (
                    id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    version TEXT NOT NULL,
                    artifact_uri TEXT,
                    metrics_json TEXT,
                    active INTEGER DEFAULT 0,
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS threat_intel_cache (
                    cve_id TEXT PRIMARY KEY,
                    epss REAL DEFAULT 0.0,
                    percentile REAL DEFAULT 0.0,
                    model_version TEXT,
                    cisa_kev INTEGER DEFAULT 0,
                    kev_due_date TEXT,
                    advisory_source TEXT DEFAULT 'first+cisa',
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS shadow_predictions (
                    id TEXT PRIMARY KEY,
                    model_id TEXT NOT NULL,
                    finding_id TEXT NOT NULL,
                    p_false_positive REAL NOT NULL,
                    predicted_label INTEGER NOT NULL,
                    actual_label INTEGER,
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS custom_rules (
                    id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    type TEXT NOT NULL,
                    rule_category TEXT NOT NULL,
                    nl_prompt TEXT,
                    languages TEXT,
                    severity TEXT,
                    cwe TEXT,
                    standards TEXT,
                    regex TEXT,
                    description TEXT,
                    remediation TEXT,
                    yaml_representation TEXT,
                    is_active INTEGER DEFAULT 1,
                    project_id TEXT,
                    project_name TEXT
                );

                CREATE TABLE IF NOT EXISTS integrations (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS audit_logs (
                    id TEXT PRIMARY KEY,
                    org_id TEXT DEFAULT 'org_default',
                    user_id TEXT,
                    event_type TEXT NOT NULL,
                    action TEXT,
                    target_type TEXT,
                    target_id TEXT,
                    finding_id TEXT,
                    project_id TEXT,
                    user TEXT NOT NULL,
                    details TEXT NOT NULL,
                    timestamp TEXT NOT NULL,
                    prev_hash TEXT DEFAULT '',
                    cryptographic_seal TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS api_tokens (
                    id TEXT PRIMARY KEY,
                    org_id TEXT DEFAULT 'org_default',
                    user_id TEXT NOT NULL,
                    name TEXT NOT NULL,
                    token_prefix TEXT NOT NULL,
                    token_hash TEXT UNIQUE NOT NULL,
                    role TEXT NOT NULL,
                    scoped_projects TEXT DEFAULT '[]',
                    expires_at TEXT,
                    revoked_at TEXT,
                    last_used_at TEXT,
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS policy_waivers (
                    id TEXT PRIMARY KEY,
                    org_id TEXT DEFAULT 'org_default',
                    project_id TEXT,
                    finding_id TEXT,
                    rule_id TEXT,
                    reason TEXT NOT NULL,
                    status TEXT DEFAULT 'active',
                    approved_by TEXT NOT NULL,
                    created_by TEXT NOT NULL,
                    expires_at TEXT NOT NULL,
                    revoked_at TEXT,
                    created_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_waivers_project ON policy_waivers(project_id);

                CREATE TABLE IF NOT EXISTS webauthn_credentials (
                    id TEXT PRIMARY KEY,
                    user_id TEXT NOT NULL,
                    org_id TEXT DEFAULT 'org_default',
                    credential_id TEXT UNIQUE NOT NULL,
                    label TEXT NOT NULL,
                    public_key_pem TEXT NOT NULL,
                    sign_count INTEGER DEFAULT 0,
                    transports TEXT DEFAULT '[]',
                    created_at TEXT NOT NULL,
                    last_used_at TEXT
                );

                CREATE TABLE IF NOT EXISTS scim_groups (
                    id TEXT PRIMARY KEY,
                    org_id TEXT DEFAULT 'org_default',
                    external_id TEXT,
                    display_name TEXT NOT NULL,
                    mapped_role TEXT DEFAULT 'developer',
                    project_ids_json TEXT DEFAULT '[]',
                    members_json TEXT DEFAULT '[]',
                    synced_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS remediation_campaigns (
                    id TEXT PRIMARY KEY,
                    org_id TEXT DEFAULT 'org_default',
                    name TEXT NOT NULL,
                    target_selector TEXT NOT NULL,
                    status TEXT DEFAULT 'completed',
                    created_by TEXT NOT NULL,
                    total_targets INTEGER DEFAULT 0,
                    patched_count INTEGER DEFAULT 0,
                    pr_count INTEGER DEFAULT 0,
                    results_json TEXT DEFAULT '[]',
                    created_at TEXT NOT NULL
                );
                """
            )
            self._migrate_existing_columns(conn)
            self._migrate_and_deduplicate_findings(conn)

    def _migrate_existing_columns(self, conn: sqlite3.Connection) -> None:
        migrations = {
            "users": [
                ("org_id", "TEXT DEFAULT 'org_default'"),
                ("external_sub", "TEXT"),
                ("mfa_secret", "TEXT DEFAULT ''"),
                ("mfa_enabled", "INTEGER DEFAULT 0"),
            ],
            "projects": [
                ("org_id", "TEXT DEFAULT 'org_default'"),
                ("llm_policy", "TEXT DEFAULT 'redacted'"),
                ("criticality", "REAL DEFAULT 1.0"),
                ("exposure", "TEXT DEFAULT 'internal'"),
                ("data_sensitivity", "TEXT DEFAULT 'internal'"),
            ],
            "scans": [
                ("ref", "TEXT"),
                ("commit_sha", "TEXT"),
                ("pipeline_details", "TEXT"),
            ],
            "findings": [
                ("detector_id", "TEXT"),
                ("snippet_hash", "TEXT"),
                ("ticket_assigned_to", "TEXT"),
                ("ticket_assigned_email", "TEXT"),
                ("first_seen", "TEXT"),
                ("last_seen", "TEXT"),
                ("fingerprint", "TEXT"),
                ("cisa_kev", "INTEGER DEFAULT 0"),
                ("cisa_kev_due_date", "TEXT"),
                ("ai_confidence_score", "REAL"),
                ("ai_confidence_label", "TEXT"),
                ("ai_confidence_rationale", "TEXT"),
                ("dependency_lag_versions", "TEXT"),
                ("reachability_status", "TEXT DEFAULT 'UNKNOWN'"),
                ("entropy", "REAL"),
                ("masked_value", "TEXT"),
                ("rule_id", "TEXT"),
                ("metadata_json", "TEXT"),
            ],
            "triage_events": [
                ("feature_snapshot_json", "TEXT"),
                ("label", "INTEGER"),
            ],
            "custom_rules": [
                ("project_id", "TEXT"),
                ("project_name", "TEXT"),
            ],
            "audit_logs": [
                ("org_id", "TEXT DEFAULT 'org_default'"),
                ("user_id", "TEXT"),
                ("action", "TEXT"),
                ("target_type", "TEXT"),
                ("target_id", "TEXT"),
                ("prev_hash", "TEXT DEFAULT ''"),
            ],
        }
        for table, cols_def in migrations.items():
            try:
                existing = {c[1] for c in conn.execute(f"PRAGMA table_info({table})").fetchall()}
                for col_name, col_type in cols_def:
                    if col_name not in existing:
                        conn.execute(f"ALTER TABLE {table} ADD COLUMN {col_name} {col_type}")
            except Exception:
                pass

    def _migrate_and_deduplicate_findings(self, conn: sqlite3.Connection) -> None:
        rows = conn.execute("SELECT * FROM findings ORDER BY last_seen DESC, id DESC").fetchall()
        seen: dict[tuple[str, str], str] = {}
        for row in rows:
            item = dict(row)
            fp = item.get("fingerprint") or compute_finding_fingerprint(item.get("project_id") or "", item)
            if not item.get("fingerprint"):
                conn.execute("UPDATE findings SET fingerprint = ? WHERE id = ?", (fp, item["id"]))
            key = (item.get("project_id") or "", fp)
            if key in seen:
                conn.execute("DELETE FROM findings WHERE id = ?", (item["id"],))
            else:
                seen[key] = item["id"]

    def _ensure_default_org(self) -> None:
        now = dt.datetime.now(dt.timezone.utc).isoformat()
        with self._get_conn() as conn:
            conn.execute(
                "INSERT OR IGNORE INTO orgs (id, name, created_at) VALUES (?, ?, ?)",
                ("org_default", "Default Organization", now),
            )

    def bootstrap_admin(
        self,
        username: str,
        password: str,
        email: str,
        *,
        org_id: str = "org_default",
    ) -> Dict[str, Any]:
        """Explicitly create an initial admin user (never hardcoded or auto-run without credentials)."""
        if not password or len(password) < 8:
            raise ValueError("Bootstrap admin password must be at least 8 characters")
        existing = self.get_user_by_username(username)
        if existing:
            return existing
        return self.create_user(username=username, email=email, password=password, role="admin", org_id=org_id)

    # ── User & Project Membership Methods ───────────────────────────────
    def _get_user_assigned_projects_conn(self, conn: sqlite3.Connection, user_id_or_username: str) -> List[str]:
        rows = conn.execute(
            """
            SELECT pm.project_id FROM project_members pm
            JOIN users u ON u.id = pm.user_id
            WHERE pm.user_id = ? OR u.username = ?
            """,
            (user_id_or_username, user_id_or_username),
        ).fetchall()
        return [r["project_id"] for r in rows]

    def _get_project_members_conn(self, conn: sqlite3.Connection, project_id: str) -> List[Dict[str, Any]]:
        rows = conn.execute(
            """
            SELECT u.id, u.username, u.email, u.role as user_role, pm.role as project_role, pm.assigned_at
            FROM project_members pm
            JOIN users u ON u.id = pm.user_id
            WHERE pm.project_id = ?
            """,
            (project_id,),
        ).fetchall()
        return [dict(r) for r in rows]

    def _enrich_user_dict(self, conn: sqlite3.Connection, row: sqlite3.Row | None) -> Optional[Dict[str, Any]]:
        if not row:
            return None
        d = dict(row)
        d["assigned_projects"] = self._get_user_assigned_projects_conn(conn, d["id"])
        return d

    def get_user_by_username(self, username: str) -> Optional[Dict[str, Any]]:
        with self._get_conn() as conn:
            row = conn.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
            return self._enrich_user_dict(conn, row)

    def get_user_by_id(self, user_id: str) -> Optional[Dict[str, Any]]:
        with self._get_conn() as conn:
            row = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
            return self._enrich_user_dict(conn, row)

    def get_user_by_email(self, email: str) -> Optional[Dict[str, Any]]:
        if not email:
            return None
        clean_email = email.strip().lower()
        with self._get_conn() as conn:
            row = conn.execute("SELECT * FROM users WHERE LOWER(email) = ?", (clean_email,)).fetchone()
            if not row and "@" in clean_email:
                prefix = clean_email.split("@", 1)[0]
                row = conn.execute("SELECT * FROM users WHERE LOWER(username) = ?", (prefix,)).fetchone()
            return self._enrich_user_dict(conn, row)

    def list_users(self) -> List[Dict[str, Any]]:
        with self._get_conn() as conn:
            rows = conn.execute(
                "SELECT id, org_id, username, email, role, created_at FROM users ORDER BY created_at DESC"
            ).fetchall()
            out = []
            for r in rows:
                d = dict(r)
                d["assigned_projects"] = self._get_user_assigned_projects_conn(conn, d["id"])
                out.append(d)
            return out

    def assign_findings_to_user_email(self, email: str, username: str) -> int:
        if not email or not username:
            return 0
        clean_email = email.strip().lower()
        with self._get_conn() as conn:
            cur = conn.execute(
                """
                UPDATE findings
                SET ticket_assigned_to = ?, ticket_assigned_email = ?
                WHERE LOWER(author_email) = ?
                """,
                (username, email.strip(), clean_email),
            )
            return cur.rowcount

    def create_user(
        self,
        username: str,
        email: str,
        password: str,
        role: str,
        assigned_projects: Optional[List[str]] = None,
        org_id: str = "org_default",
    ) -> Dict[str, Any]:
        uid = str(uuid.uuid4())
        now = dt.datetime.now(dt.timezone.utc).isoformat()
        p_hash = hash_password(password)
        with self._get_conn() as conn:
            conn.execute(
                """
                INSERT INTO users (id, org_id, username, email, password_hash, role, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (uid, org_id, username, email, p_hash, role, now),
            )
            if assigned_projects:
                for pid in assigned_projects:
                    conn.execute(
                        "INSERT OR IGNORE INTO project_members (id, project_id, user_id, role, assigned_at) VALUES (?, ?, ?, 'member', ?)",
                        (str(uuid.uuid4()), pid, uid, now),
                    )
        self.assign_findings_to_user_email(email, username)
        return {
            "id": uid,
            "org_id": org_id,
            "username": username,
            "email": email,
            "role": role,
            "assigned_projects": assigned_projects or [],
            "created_at": now,
        }

    def update_user(
        self,
        user_id: str,
        role: Optional[str] = None,
        password: Optional[str] = None,
        email: Optional[str] = None,
        assigned_projects: Optional[List[str]] = None,
    ) -> Optional[Dict[str, Any]]:
        with self._get_conn() as conn:
            row = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
            if not row:
                return None
            new_role = role if role is not None else row["role"]
            new_email = email if email is not None else row["email"]
            new_hash = hash_password(password) if password else row["password_hash"]
            conn.execute(
                "UPDATE users SET role = ?, email = ?, password_hash = ? WHERE id = ?",
                (new_role, new_email, new_hash, user_id),
            )
            if assigned_projects is not None:
                now = dt.datetime.now(dt.timezone.utc).isoformat()
                conn.execute("DELETE FROM project_members WHERE user_id = ?", (user_id,))
                for pid in assigned_projects:
                    conn.execute(
                        "INSERT OR IGNORE INTO project_members (id, project_id, user_id, role, assigned_at) VALUES (?, ?, ?, 'member', ?)",
                        (str(uuid.uuid4()), pid, user_id, now),
                    )
            if email is not None:
                self.assign_findings_to_user_email(new_email, row["username"])
            updated = conn.execute("SELECT id, org_id, username, email, role, created_at FROM users WHERE id = ?", (user_id,)).fetchone()
            return self._enrich_user_dict(conn, updated)

    def delete_user(self, user_id: str) -> bool:
        with self._get_conn() as conn:
            conn.execute("DELETE FROM project_members WHERE user_id = ?", (user_id,))
            conn.execute("DELETE FROM api_tokens WHERE user_id = ?", (user_id,))
            cur = conn.execute("DELETE FROM users WHERE id = ?", (user_id,))
            return cur.rowcount > 0

    def set_user_mfa(self, user_id: str, secret: str, enabled: bool) -> None:
        with self._get_conn() as conn:
            conn.execute(
                "UPDATE users SET mfa_secret = ?, mfa_enabled = ? WHERE id = ?",
                (secret, 1 if enabled else 0, user_id),
            )

    def get_user_mfa(self, user_id: str) -> Dict[str, Any]:
        with self._get_conn() as conn:
            row = conn.execute("SELECT mfa_secret, mfa_enabled FROM users WHERE id = ?", (user_id,)).fetchone()
            if not row:
                return {"mfa_secret": "", "mfa_enabled": False}
            return {"mfa_secret": row["mfa_secret"] or "", "mfa_enabled": bool(row["mfa_enabled"])}

    def create_api_token(
        self,
        *,
        user_id: str,
        name: str,
        role: str,
        org_id: str = "org_default",
        scoped_projects: Optional[List[str]] = None,
        expires_days: int = 90,
    ) -> Dict[str, Any]:
        raw_token = f"nxp_{secrets.token_urlsafe(32)}"
        token_hash = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()
        token_prefix = raw_token[:12]
        tid = f"TOK-{uuid.uuid4().hex[:10].upper()}"
        now = dt.datetime.now(dt.timezone.utc)
        expires_at = (now + dt.timedelta(days=max(1, int(expires_days)))).isoformat()
        scopes = [str(p) for p in (scoped_projects or []) if str(p).strip()]
        with self._get_conn() as conn:
            conn.execute(
                """
                INSERT INTO api_tokens (
                    id, org_id, user_id, name, token_prefix, token_hash, role,
                    scoped_projects, expires_at, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (tid, org_id, user_id, name.strip() or "CI Token", token_prefix, token_hash, role, json.dumps(scopes), expires_at, now.isoformat()),
            )
        return {
            "id": tid,
            "name": name.strip() or "CI Token",
            "token": raw_token,
            "token_prefix": token_prefix,
            "role": role,
            "org_id": org_id,
            "scoped_projects": scopes,
            "expires_at": expires_at,
            "created_at": now.isoformat(),
        }

    def list_api_tokens(self, *, user_id: Optional[str] = None, org_id: str = "org_default") -> List[Dict[str, Any]]:
        with self._get_conn() as conn:
            if user_id:
                rows = conn.execute(
                    "SELECT id, org_id, user_id, name, token_prefix, role, scoped_projects, expires_at, revoked_at, last_used_at, created_at "
                    "FROM api_tokens WHERE user_id = ? ORDER BY created_at DESC",
                    (user_id,),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT id, org_id, user_id, name, token_prefix, role, scoped_projects, expires_at, revoked_at, last_used_at, created_at "
                    "FROM api_tokens WHERE org_id = ? ORDER BY created_at DESC",
                    (org_id,),
                ).fetchall()
            out = []
            for r in rows:
                d = dict(r)
                try:
                    d["scoped_projects"] = json.loads(d.get("scoped_projects") or "[]")
                except Exception:
                    d["scoped_projects"] = []
                out.append(d)
            return out

    def revoke_api_token(self, token_id: str, *, user_id: Optional[str] = None, org_id: str = "org_default") -> bool:
        now = dt.datetime.now(dt.timezone.utc).isoformat()
        with self._get_conn() as conn:
            if user_id:
                cur = conn.execute(
                    "UPDATE api_tokens SET revoked_at = ? WHERE id = ? AND user_id = ? AND revoked_at IS NULL",
                    (now, token_id, user_id),
                )
            else:
                cur = conn.execute(
                    "UPDATE api_tokens SET revoked_at = ? WHERE id = ? AND org_id = ? AND revoked_at IS NULL",
                    (now, token_id, org_id),
                )
            return cur.rowcount > 0

    def authenticate_api_token(self, raw_token: str) -> Optional[Dict[str, Any]]:
        if not raw_token or not raw_token.startswith("nxp_"):
            return None
        thash = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()
        now = dt.datetime.now(dt.timezone.utc)
        with self._get_conn() as conn:
            row = conn.execute("SELECT * FROM api_tokens WHERE token_hash = ?", (thash,)).fetchone()
            if not row or row["revoked_at"]:
                return None
            exp_dt = parse_date_safely(row["expires_at"])
            if exp_dt and exp_dt < now.replace(tzinfo=None):
                return None
            user = conn.execute("SELECT * FROM users WHERE id = ?", (row["user_id"],)).fetchone()
            if not user:
                return None
            conn.execute("UPDATE api_tokens SET last_used_at = ? WHERE id = ?", (now.isoformat(), row["id"]))
            try:
                scoped = json.loads(row["scoped_projects"] or "[]")
            except Exception:
                scoped = []
            user_assigned = self._get_user_assigned_projects_conn(conn, user["id"])
            effective_projects = scoped if scoped else user_assigned
            return {
                "token_id": row["id"],
                "user_id": user["id"],
                "username": user["username"],
                "email": user["email"],
                "role": row["role"] or user["role"],
                "org_id": row["org_id"] or user["org_id"] or "org_default",
                "assigned_projects": effective_projects,
            }

    def create_waiver(
        self,
        *,
        reason: str,
        approved_by: str,
        created_by: str,
        expires_days: int = 14,
        expires_at: Optional[str] = None,
        project_id: Optional[str] = None,
        finding_id: Optional[str] = None,
        rule_id: Optional[str] = None,
        org_id: str = "org_default",
    ) -> Dict[str, Any]:
        wid = f"WVR-{uuid.uuid4().hex[:10].upper()}"
        now = dt.datetime.now(dt.timezone.utc)
        exp_iso = expires_at or (now + dt.timedelta(days=max(1, min(365, int(expires_days))))).isoformat()
        with self._get_conn() as conn:
            conn.execute(
                """
                INSERT INTO policy_waivers (
                    id, org_id, project_id, finding_id, rule_id, reason, status,
                    approved_by, created_by, expires_at, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, 'active', ?, ?, ?, ?)
                """,
                (
                    wid,
                    org_id,
                    project_id,
                    finding_id,
                    rule_id,
                    reason.strip() or "Approved time-bound exception",
                    approved_by,
                    created_by,
                    exp_iso,
                    now.isoformat(),
                ),
            )
        return {
            "id": wid,
            "org_id": org_id,
            "project_id": project_id,
            "finding_id": finding_id,
            "rule_id": rule_id,
            "reason": reason.strip() or "Approved time-bound exception",
            "status": "active",
            "approved_by": approved_by,
            "created_by": created_by,
            "expires_at": exp_iso,
            "revoked_at": None,
            "created_at": now.isoformat(),
        }

    def list_waivers(
        self,
        *,
        org_id: str = "org_default",
        project_id: Optional[str] = None,
        active_only: bool = False,
    ) -> List[Dict[str, Any]]:
        now_naive = dt.datetime.now(dt.timezone.utc).replace(tzinfo=None)
        with self._get_conn() as conn:
            if project_id:
                rows = conn.execute(
                    "SELECT * FROM policy_waivers WHERE org_id = ? AND (project_id = ? OR project_id IS NULL) ORDER BY created_at DESC",
                    (org_id, project_id),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM policy_waivers WHERE org_id = ? ORDER BY created_at DESC",
                    (org_id,),
                ).fetchall()
        out: List[Dict[str, Any]] = []
        for r in rows:
            d = dict(r)
            exp_dt = parse_date_safely(d.get("expires_at"))
            if d.get("revoked_at"):
                d["effective_status"] = "revoked"
            elif exp_dt and exp_dt <= now_naive:
                d["effective_status"] = "expired"
            else:
                d["effective_status"] = "active"
            if active_only and d["effective_status"] != "active":
                continue
            out.append(d)
        return out

    def revoke_waiver(self, waiver_id: str, *, org_id: str = "org_default") -> bool:
        now = dt.datetime.now(dt.timezone.utc).isoformat()
        with self._get_conn() as conn:
            cur = conn.execute(
                "UPDATE policy_waivers SET status = 'revoked', revoked_at = ? WHERE id = ? AND org_id = ? AND revoked_at IS NULL",
                (now, waiver_id, org_id),
            )
            return cur.rowcount > 0

    def create_webauthn_credential(
        self,
        *,
        user_id: str,
        credential_id: str,
        label: str,
        public_key_pem: str,
        org_id: str = "org_default",
        sign_count: int = 0,
        transports: Optional[List[str]] = None,
    ) -> Dict[str, Any]:
        cid = f"PK-{uuid.uuid4().hex[:10].upper()}"
        now = dt.datetime.now(dt.timezone.utc).isoformat()
        tr_json = json.dumps(list(transports or ["internal", "usb"]))
        with self._get_conn() as conn:
            conn.execute(
                """
                INSERT INTO webauthn_credentials (
                    id, user_id, org_id, credential_id, label, public_key_pem, sign_count, transports, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (cid, user_id, org_id, credential_id, label.strip() or "Hardware Passkey", public_key_pem, int(sign_count), tr_json, now),
            )
        return {
            "id": cid,
            "user_id": user_id,
            "org_id": org_id,
            "credential_id": credential_id,
            "label": label.strip() or "Hardware Passkey",
            "sign_count": int(sign_count),
            "transports": json.loads(tr_json),
            "created_at": now,
        }

    def list_webauthn_credentials(self, *, user_id: Optional[str] = None, org_id: str = "org_default") -> List[Dict[str, Any]]:
        with self._get_conn() as conn:
            if user_id:
                rows = conn.execute(
                    "SELECT id, user_id, org_id, credential_id, label, sign_count, transports, created_at, last_used_at "
                    "FROM webauthn_credentials WHERE user_id = ? ORDER BY created_at DESC",
                    (user_id,),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT id, user_id, org_id, credential_id, label, sign_count, transports, created_at, last_used_at "
                    "FROM webauthn_credentials WHERE org_id = ? ORDER BY created_at DESC",
                    (org_id,),
                ).fetchall()
        out: List[Dict[str, Any]] = []
        for r in rows:
            d = dict(r)
            d["transports"] = _json_loads_safe(d.get("transports"), [])
            out.append(d)
        return out

    def get_webauthn_credential(self, credential_id: str) -> Optional[Dict[str, Any]]:
        with self._get_conn() as conn:
            row = conn.execute(
                "SELECT * FROM webauthn_credentials WHERE credential_id = ? OR id = ?",
                (credential_id, credential_id),
            ).fetchone()
            return dict(row) if row else None

    def update_webauthn_sign_count(self, credential_id: str, new_count: int) -> None:
        now = dt.datetime.now(dt.timezone.utc).isoformat()
        with self._get_conn() as conn:
            conn.execute(
                "UPDATE webauthn_credentials SET sign_count = ?, last_used_at = ? WHERE credential_id = ?",
                (int(new_count), now, credential_id),
            )

    def delete_webauthn_credential(self, cred_id: str, *, user_id: Optional[str] = None, org_id: str = "org_default") -> bool:
        with self._get_conn() as conn:
            if user_id:
                cur = conn.execute(
                    "DELETE FROM webauthn_credentials WHERE (id = ? OR credential_id = ?) AND user_id = ?",
                    (cred_id, cred_id, user_id),
                )
            else:
                cur = conn.execute(
                    "DELETE FROM webauthn_credentials WHERE (id = ? OR credential_id = ?) AND org_id = ?",
                    (cred_id, cred_id, org_id),
                )
            return cur.rowcount > 0

    def upsert_scim_group(
        self,
        *,
        display_name: str,
        mapped_role: str = "developer",
        project_ids: Optional[List[str]] = None,
        members: Optional[List[Dict[str, Any]]] = None,
        external_id: Optional[str] = None,
        group_id: Optional[str] = None,
        org_id: str = "org_default",
    ) -> Dict[str, Any]:
        gid = group_id or f"SCIM-{uuid.uuid4().hex[:10].upper()}"
        now = dt.datetime.now(dt.timezone.utc).isoformat()
        pids_json = json.dumps(list(project_ids or []))
        mem_json = json.dumps(list(members or []))
        with self._get_conn() as conn:
            existing = conn.execute(
                "SELECT id FROM scim_groups WHERE id = ? OR (org_id = ? AND LOWER(display_name) = LOWER(?))",
                (gid, org_id, display_name),
            ).fetchone()
            if existing:
                gid = existing["id"]
                conn.execute(
                    """
                    UPDATE scim_groups
                    SET external_id = ?, display_name = ?, mapped_role = ?, project_ids_json = ?, members_json = ?, synced_at = ?
                    WHERE id = ?
                    """,
                    (external_id, display_name, mapped_role, pids_json, mem_json, now, gid),
                )
            else:
                conn.execute(
                    """
                    INSERT INTO scim_groups (id, org_id, external_id, display_name, mapped_role, project_ids_json, members_json, synced_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (gid, org_id, external_id, display_name, mapped_role, pids_json, mem_json, now),
                )
        return {
            "id": gid,
            "org_id": org_id,
            "external_id": external_id,
            "displayName": display_name,
            "display_name": display_name,
            "mapped_role": mapped_role,
            "project_ids": list(project_ids or []),
            "members": list(members or []),
            "synced_at": now,
        }

    def list_scim_groups(self, *, org_id: str = "org_default") -> List[Dict[str, Any]]:
        with self._get_conn() as conn:
            rows = conn.execute("SELECT * FROM scim_groups WHERE org_id = ? ORDER BY synced_at DESC", (org_id,)).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            d["displayName"] = d["display_name"]
            d["project_ids"] = _json_loads_safe(d.get("project_ids_json"), [])
            d["members"] = _json_loads_safe(d.get("members_json"), [])
            out.append(d)
        return out

    def create_remediation_campaign(
        self,
        *,
        name: str,
        target_selector: Dict[str, Any],
        created_by: str,
        total_targets: int,
        patched_count: int,
        pr_count: int,
        results: List[Dict[str, Any]],
        org_id: str = "org_default",
    ) -> Dict[str, Any]:
        cid = f"CMP-{uuid.uuid4().hex[:10].upper()}"
        now = dt.datetime.now(dt.timezone.utc).isoformat()
        with self._get_conn() as conn:
            conn.execute(
                """
                INSERT INTO remediation_campaigns (
                    id, org_id, name, target_selector, status, created_by,
                    total_targets, patched_count, pr_count, results_json, created_at
                ) VALUES (?, ?, ?, ?, 'completed', ?, ?, ?, ?, ?, ?)
                """,
                (cid, org_id, name, json.dumps(target_selector), created_by, total_targets, patched_count, pr_count, json.dumps(results), now),
            )
        return {
            "id": cid,
            "org_id": org_id,
            "name": name,
            "target_selector": target_selector,
            "status": "completed",
            "created_by": created_by,
            "total_targets": total_targets,
            "patched_count": patched_count,
            "pr_count": pr_count,
            "results": results,
            "created_at": now,
        }

    def list_remediation_campaigns(self, *, org_id: str = "org_default") -> List[Dict[str, Any]]:
        with self._get_conn() as conn:
            rows = conn.execute("SELECT * FROM remediation_campaigns WHERE org_id = ? ORDER BY created_at DESC", (org_id,)).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            d["target_selector"] = _json_loads_safe(d.get("target_selector"), {})
            d["results"] = _json_loads_safe(d.get("results_json"), [])
            out.append(d)
        return out

    def assign_user_to_project(self, project_id: str, user_id: str, role: Optional[str] = "member") -> bool:
        now = dt.datetime.now(dt.timezone.utc).isoformat()
        with self._get_conn() as conn:
            conn.execute(
                """
                INSERT INTO project_members (id, project_id, user_id, role, assigned_at)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(project_id, user_id) DO UPDATE SET role = excluded.role
                """,
                (str(uuid.uuid4()), project_id, user_id, role or "member", now),
            )
            return True

    def remove_user_from_project(self, project_id: str, user_id: str) -> bool:
        with self._get_conn() as conn:
            cur = conn.execute(
                "DELETE FROM project_members WHERE project_id = ? AND user_id = ?",
                (project_id, user_id),
            )
            return cur.rowcount > 0

    def set_user_projects(self, user_id: str, project_ids: List[str]) -> bool:
        now = dt.datetime.now(dt.timezone.utc).isoformat()
        with self._get_conn() as conn:
            conn.execute("DELETE FROM project_members WHERE user_id = ?", (user_id,))
            for pid in project_ids:
                conn.execute(
                    "INSERT OR IGNORE INTO project_members (id, project_id, user_id, role, assigned_at) VALUES (?, ?, ?, 'member', ?)",
                    (str(uuid.uuid4()), pid, user_id, now),
                )
            return True

    def set_project_members(self, project_id: str, user_ids: List[str]) -> bool:
        now = dt.datetime.now(dt.timezone.utc).isoformat()
        with self._get_conn() as conn:
            conn.execute("DELETE FROM project_members WHERE project_id = ?", (project_id,))
            for uid in user_ids:
                conn.execute(
                    "INSERT OR IGNORE INTO project_members (id, project_id, user_id, role, assigned_at) VALUES (?, ?, ?, 'member', ?)",
                    (str(uuid.uuid4()), project_id, uid, now),
                )
            return True

    def get_user_assigned_projects(self, user_id_or_username: str) -> List[str]:
        with self._get_conn() as conn:
            return self._get_user_assigned_projects_conn(conn, user_id_or_username)

    def get_project_members(self, project_id: str) -> List[Dict[str, Any]]:
        with self._get_conn() as conn:
            return self._get_project_members_conn(conn, project_id)

    def get_projects_with_user_findings(self, username: str, email: Optional[str] = None) -> List[str]:
        with self._get_conn() as conn:
            clauses = ["LOWER(ticket_assigned_to) = LOWER(?)", "LOWER(author_name) = LOWER(?)"]
            params: List[Any] = [username, username]
            if email:
                clauses.extend(["LOWER(ticket_assigned_email) = LOWER(?)", "LOWER(author_email) = LOWER(?)"])
                params.extend([email, email])
            sql = f"SELECT DISTINCT project_id FROM findings WHERE {' OR '.join(clauses)}"
            return [r["project_id"] for r in conn.execute(sql, params).fetchall()]

    # ── Project Methods ─────────────────────────────────────────────────
    def list_projects(self) -> List[Dict[str, Any]]:
        with self._get_conn() as conn:
            rows = conn.execute("SELECT * FROM projects ORDER BY created_at DESC").fetchall()
            out = []
            for r in rows:
                d = dict(r)
                d["members"] = self._get_project_members_conn(conn, d["id"])
                out.append(d)
            return out

    def get_project_by_id(self, project_id: str) -> Optional[Dict[str, Any]]:
        with self._get_conn() as conn:
            row = conn.execute("SELECT * FROM projects WHERE id = ?", (project_id,)).fetchone()
            if not row:
                return None
            d = dict(row)
            d["members"] = self._get_project_members_conn(conn, d["id"])
            return d

    def create_project(
        self,
        name: str,
        description: str = "",
        git_url: str = "",
        git_branch: str = "main",
        git_pat: str = "",
        created_by: str = "system",
        assigned_users: Optional[List[str]] = None,
        *,
        org_id: str = "org_default",
        llm_policy: str = "redacted",
        criticality: float = 1.0,
        exposure: str = "internal",
    ) -> Dict[str, Any]:
        pid = str(uuid.uuid4())
        now = dt.datetime.now(dt.timezone.utc).isoformat()
        with self._get_conn() as conn:
            conn.execute(
                """
                INSERT INTO projects (
                    id, org_id, name, description, git_url, git_branch, git_pat,
                    llm_policy, criticality, exposure, created_by, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (pid, org_id, name, description, git_url, git_branch, git_pat, llm_policy, criticality, exposure, created_by, now),
            )
            if assigned_users:
                for uid in assigned_users:
                    conn.execute(
                        "INSERT OR IGNORE INTO project_members (id, project_id, user_id, role, assigned_at) VALUES (?, ?, ?, 'member', ?)",
                        (str(uuid.uuid4()), pid, uid, now),
                    )
        return {
            "id": pid,
            "org_id": org_id,
            "name": name,
            "description": description,
            "git_url": git_url,
            "git_branch": git_branch,
            "llm_policy": llm_policy,
            "criticality": criticality,
            "exposure": exposure,
            "created_by": created_by,
            "created_at": now,
            "risk_score": 0.0,
        }

    def delete_project(self, project_id: str) -> bool:
        with self._get_conn() as conn:
            conn.execute("DELETE FROM project_members WHERE project_id = ?", (project_id,))
            cur = conn.execute("DELETE FROM projects WHERE id = ?", (project_id,))
            return cur.rowcount > 0

    def update_project(self, project_id: str, updates: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        allowed = {"name", "description", "git_url", "git_branch", "criticality", "exposure", "llm_policy", "environment"}
        clean = {k: v for k, v in updates.items() if k in allowed and v is not None}
        if not clean:
            return self.get_project_by_id(project_id)
        sets = ", ".join(f"{k} = ?" for k in clean)
        vals = list(clean.values()) + [project_id]
        with self._get_conn() as conn:
            cur = conn.execute(f"UPDATE projects SET {sets} WHERE id = ?", vals)
            if cur.rowcount == 0:
                return None
        return self.get_project_by_id(project_id)

    def purge_project_data(self, project_id: str) -> Dict[str, int]:
        """Hard-delete findings, variants, code_vectors, project_memories, scans, and triage events for a project."""
        counts: Dict[str, int] = {}
        with self._get_conn() as conn:
            fids = [r["id"] for r in conn.execute("SELECT id FROM findings WHERE project_id = ?", (project_id,)).fetchall()]
            if fids:
                placeholders = ",".join("?" for _ in fids)
                c_te = conn.execute(f"DELETE FROM triage_events WHERE finding_id IN ({placeholders})", fids)
                counts["triage_events"] = c_te.rowcount
            else:
                counts["triage_events"] = 0
            for tbl in ("variants", "code_vectors", "project_memories", "incident_links", "learned_rules", "findings", "scans"):
                cur = conn.execute(f"DELETE FROM {tbl} WHERE project_id = ?", (project_id,))
                counts[tbl] = cur.rowcount
        return counts

    def cancel_scan(self, scan_id: str) -> bool:
        now = dt.datetime.now(dt.timezone.utc).isoformat()
        with self._get_conn() as conn:
            cur = conn.execute(
                "UPDATE scans SET status = 'cancelled', completed_at = ? WHERE id = ? AND status IN ('queued', 'running')",
                (now, scan_id),
            )
            return cur.rowcount > 0

    # ── Scan & Findings Methods ─────────────────────────────────────────
    def create_scan(
        self,
        project_id: str,
        project_name: str,
        scan_type: str = "full",
        ref: Optional[str] = None,
        commit_sha: Optional[str] = None,
    ) -> str:
        sid = str(uuid.uuid4())
        now = dt.datetime.now(dt.timezone.utc).isoformat()
        with self._get_conn() as conn:
            conn.execute(
                """
                INSERT INTO scans (id, project_id, project_name, scan_type, ref, commit_sha, status, started_at)
                VALUES (?, ?, ?, ?, ?, ?, 'running', ?)
                """,
                (sid, project_id, project_name, scan_type, ref, commit_sha, now),
            )
        return sid

    def update_scan_results(
        self,
        scan_id: str,
        project_id: str,
        findings: List[Dict[str, Any]],
        error_msg: Optional[str] = None,
        pipeline_details: Optional[Dict[str, Any]] = None,
    ) -> None:
        now = dt.datetime.now(dt.timezone.utc).isoformat()
        status = "failed" if error_msg else "completed"

        with self._get_conn() as conn:
            if error_msg:
                conn.execute(
                    """
                    UPDATE scans SET status = ?, completed_at = ?, error_message = ?
                    WHERE id = ?
                    """,
                    (status, now, error_msg, scan_id),
                )
                return

            existing_rows = conn.execute("SELECT * FROM findings WHERE project_id = ?", (project_id,)).fetchall()
            existing_by_fp: dict[str, dict[str, Any]] = {}
            for r in existing_rows:
                rd = dict(r)
                fp = rd.get("fingerprint") or compute_finding_fingerprint(project_id, rd)
                if not rd.get("fingerprint"):
                    conn.execute("UPDATE findings SET fingerprint = ? WHERE id = ?", (fp, rd["id"]))
                    rd["fingerprint"] = fp
                if fp in existing_by_fp:
                    prev = existing_by_fp[fp]
                    if (rd.get("jira_key") or rd.get("zammad_id") or rd.get("ticket_assigned_to")) and not (
                        prev.get("jira_key") or prev.get("zammad_id") or prev.get("ticket_assigned_to")
                    ):
                        conn.execute("DELETE FROM findings WHERE id = ?", (prev["id"],))
                        existing_by_fp[fp] = rd
                    else:
                        conn.execute("DELETE FROM findings WHERE id = ?", (rd["id"],))
                else:
                    existing_by_fp[fp] = rd

            incoming_fingerprints: set[str] = set()
            for f in findings:
                fp = f.get("fingerprint") or compute_finding_fingerprint(project_id, f)
                f["fingerprint"] = fp
                if fp in incoming_fingerprints:
                    continue
                incoming_fingerprints.add(fp)

                ftype = str(f.get("type") or "sast")
                detector_id = str(f.get("detector_id") or ftype)
                title = str(f.get("title") or "Security Issue")
                description = str(f.get("description") or "")
                remediation = str(f.get("remediation") or "")
                severity = str(f.get("severity") or f.get("raw_severity") or "MEDIUM").upper()
                cwe_id = f.get("cwe_id") or f.get("cwe")
                cve_id = f.get("cve_id") or f.get("cve")
                language = str(f.get("language") or "unknown")
                package_name = f.get("package_name")
                installed_version = f.get("installed_version")
                fixed_version = f.get("fixed_version")
                license_val = f.get("license")
                file_path = str(f.get("file_path") or "unknown")
                line_start = int(f.get("line_start") or f.get("start_line") or 1)
                line_end = int(f.get("line_end") or f.get("end_line") or line_start)
                code_snippet = str(f.get("code_snippet") or "")
                snippet_hash = str(f.get("snippet_hash") or hashlib.sha256(code_snippet.encode("utf-8")).hexdigest())
                cvss_score = float(f.get("cvss_score") if f.get("cvss_score") is not None else 5.0)
                cvss_vector = str(f.get("cvss_vector") or "")
                epss_score = float(f.get("epss_score") if f.get("epss_score") is not None else 0.01)
                epss_percentile = float(f.get("epss_percentile") if f.get("epss_percentile") is not None else 0.1)
                composite_risk = float(f.get("composite_risk_score") if f.get("composite_risk_score") is not None else cvss_score * 10.0)
                quadrant = str(f.get("quadrant") or "Q3")
                urgency = str(f.get("urgency") or severity)
                sla_days = int(f.get("sla_days") if f.get("sla_days") is not None else 30)
                standards_raw = f.get("standards")
                standards = json.dumps(standards_raw) if isinstance(standards_raw, (list, dict)) else str(standards_raw or "[]")
                cisa_kev_val = 1 if f.get("cisa_kev") else 0
                cisa_kev_due_date = f.get("cisa_kev_due_date")
                ai_conf_score = f.get("ai_confidence_score")
                ai_conf_label = f.get("ai_confidence_label")
                ai_conf_rat = f.get("ai_confidence_rationale")
                dep_lag = f.get("dependency_lag_versions")
                reachability = str(f.get("reachability_status") or "UNKNOWN")
                entropy_val = f.get("entropy")
                masked_val = f.get("masked_value")
                meta_raw = f.get("metadata") or f.get("metadata_json") or {}
                meta_json = json.dumps(meta_raw) if isinstance(meta_raw, dict) else str(meta_raw)

                if fp in existing_by_fp:
                    ex = existing_by_fp[fp]
                    finding_id = ex["id"]
                    orig_first_seen = ex.get("first_seen") or now
                    jira_key = ex.get("jira_key") or f.get("jira_key")
                    zammad_id = ex.get("zammad_id") or f.get("zammad_id")
                    t_user = ex.get("ticket_assigned_to") or f.get("ticket_assigned_to")
                    t_email = ex.get("ticket_assigned_email") or f.get("ticket_assigned_email")

                    author_name = f.get("author_name") or ex.get("author_name") or "Developer"
                    author_email = f.get("author_email") or ex.get("author_email") or ""
                    if author_email and not t_email:
                        matched = self.get_user_by_email(author_email)
                        if matched:
                            t_user = matched["username"]
                            t_email = matched["email"]

                    curr_status = ex.get("status") or "open"
                    if curr_status in ("resolved", "fixed"):
                        curr_status = "open"

                    conn.execute(
                        """
                        UPDATE findings SET
                            scan_id=?, type=?, detector_id=?, title=?, description=?, remediation=?, severity=?,
                            cwe_id=?, cve_id=?, language=?, package_name=?, installed_version=?, fixed_version=?,
                            license=?, file_path=?, line_start=?, line_end=?, code_snippet=?, snippet_hash=?,
                            cvss_score=?, cvss_vector=?, epss_score=?, epss_percentile=?, composite_risk_score=?,
                            quadrant=?, urgency=?, sla_days=?, standards=?, status=?, author_name=?, author_email=?,
                            commit_hash=?, commit_date=?, commit_message=?, jira_key=?, zammad_id=?,
                            ticket_assigned_to=?, ticket_assigned_email=?, first_seen=?, last_seen=?, fingerprint=?,
                            cisa_kev=?, cisa_kev_due_date=?, ai_confidence_score=?, ai_confidence_label=?,
                            ai_confidence_rationale=?, dependency_lag_versions=?, reachability_status=?,
                            entropy=?, masked_value=?, rule_id=?, metadata_json=?
                        WHERE id=?
                        """,
                        (
                            scan_id, ftype, detector_id, title, description, remediation, severity,
                            cwe_id, cve_id, language, package_name, installed_version, fixed_version,
                            license_val, file_path, line_start, line_end, code_snippet, snippet_hash,
                            cvss_score, cvss_vector, epss_score, epss_percentile, composite_risk,
                            quadrant, urgency, sla_days, standards, curr_status,
                            author_name, author_email,
                            f.get("commit_hash") or ex.get("commit_hash") or "HEAD",
                            f.get("commit_date") or ex.get("commit_date") or now[:10],
                            f.get("commit_message") or ex.get("commit_message") or "Repository commit",
                            jira_key, zammad_id, t_user, t_email, orig_first_seen, now, fp,
                            cisa_kev_val, cisa_kev_due_date, ai_conf_score, ai_conf_label,
                            ai_conf_rat, dep_lag, reachability, entropy_val, masked_val, f.get("rule_id"),
                            meta_json, finding_id,
                        ),
                    )
                else:
                    finding_id = str(uuid.uuid4())
                    first_seen = f.get("first_seen") or f.get("commit_date") or now
                    author_name = f.get("author_name") or "Developer"
                    author_email = f.get("author_email") or ""
                    t_user = f.get("ticket_assigned_to")
                    t_email = f.get("ticket_assigned_email")
                    if not t_email and author_email:
                        matched = self.get_user_by_email(author_email)
                        if matched:
                            t_user = matched["username"]
                            t_email = matched["email"]
                            f["ticket_assigned_to"] = t_user
                            f["ticket_assigned_email"] = t_email

                    conn.execute(
                        """
                        INSERT INTO findings (
                            id, scan_id, project_id, type, detector_id, title, description, remediation, severity,
                            cwe_id, cve_id, language, package_name, installed_version, fixed_version,
                            license, file_path, line_start, line_end, code_snippet, snippet_hash,
                            cvss_score, cvss_vector, epss_score, epss_percentile, composite_risk_score,
                            quadrant, urgency, sla_days, standards, status,
                            author_name, author_email, commit_hash, commit_date, commit_message,
                            jira_key, zammad_id, ticket_assigned_to, ticket_assigned_email,
                            first_seen, last_seen, fingerprint,
                            cisa_kev, cisa_kev_due_date, ai_confidence_score, ai_confidence_label,
                            ai_confidence_rationale, dependency_lag_versions, reachability_status,
                            entropy, masked_value, rule_id, metadata_json
                        ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                        """,
                        (
                            finding_id, scan_id, project_id, ftype, detector_id, title, description, remediation, severity,
                            cwe_id, cve_id, language, package_name, installed_version, fixed_version,
                            license_val, file_path, line_start, line_end, code_snippet, snippet_hash,
                            cvss_score, cvss_vector, epss_score, epss_percentile, composite_risk,
                            quadrant, urgency, sla_days, standards, f.get("status", "open"),
                            author_name, author_email,
                            f.get("commit_hash") or "HEAD",
                            f.get("commit_date") or now[:10],
                            f.get("commit_message") or "Repository commit",
                            f.get("jira_key"), f.get("zammad_id"), t_user, t_email,
                            first_seen, now, fp,
                            cisa_kev_val, cisa_kev_due_date, ai_conf_score, ai_conf_label,
                            ai_conf_rat, dep_lag, reachability, entropy_val, masked_val, f.get("rule_id"),
                            meta_json,
                        ),
                    )

                self._upsert_finding_score_conn(
                    conn,
                    finding_id=finding_id,
                    cvss=cvss_score,
                    epss=epss_score,
                    epss_percentile=epss_percentile,
                    epss_version=str(f.get("epss_version") or "local-benchmark-v1"),
                    cisa_kev=bool(cisa_kev_val),
                    kev_due_date=cisa_kev_due_date,
                    reachability=reachability.lower(),
                    composite_risk=composite_risk,
                    quadrant=quadrant,
                    urgency=urgency,
                    sla_days=sla_days,
                    breach_prob=float(f.get("breach_prob") or min(1.0, epss_score * 1.5)),
                    forecast_basis=str(f.get("forecast_basis") or "prior_only"),
                    fp_prob=float(f.get("fp_prob") or 0.0),
                    fp_decision=str(f.get("fp_decision") or "review_queue"),
                    fp_model_version=f.get("fp_model_version"),
                    fp_explanation=f.get("fp_explanation") or {},
                    triaged_by=f.get("triaged_by"),
                    triage_rationale=ai_conf_rat,
                    updated_at=now,
                )

            scan_row = conn.execute("SELECT scan_type FROM scans WHERE id = ?", (scan_id,)).fetchone()
            scan_type = (scan_row["scan_type"] if scan_row else "full").lower()
            scan_type_map = {
                "full": {"sast", "sca", "secret", "secrets", "iac", "api", "dast"},
                "secrets": {"secret", "secrets"},
                "sca": {"sca"},
                "sast": {"sast", "secret", "secrets", "iac", "api", "dast"},
                "iac": {"iac"},
                "api": {"api"},
                "dast": {"dast"},
            }
            covered_types = scan_type_map.get(scan_type, {"sast", "sca", "secret", "secrets", "iac", "api", "dast"})
            for fp, ex in existing_by_fp.items():
                if (ex.get("type") or "sast").lower() not in covered_types:
                    continue
                if fp not in incoming_fingerprints and ex.get("status") in ("open", "in_triage", "confirmed"):
                    conn.execute("UPDATE findings SET status = 'resolved', last_seen = ? WHERE id = ?", (now, ex["id"]))

            active_rows = conn.execute(
                "SELECT severity, cvss_score, epss_score, composite_risk_score FROM findings WHERE project_id = ? AND status != 'resolved'",
                (project_id,),
            ).fetchall()
            total = len(active_rows)
            crit = sum(1 for r in active_rows if r["severity"] == "CRITICAL")
            high = sum(1 for r in active_rows if r["severity"] == "HIGH")
            med = sum(1 for r in active_rows if r["severity"] == "MEDIUM")
            low = sum(1 for r in active_rows if r["severity"] == "LOW")
            avg_cvss = round(sum(r["cvss_score"] or 0.0 for r in active_rows) / total, 1) if total > 0 else 0.0
            avg_epss = round(sum(r["epss_score"] or 0.0 for r in active_rows) / total, 4) if total > 0 else 0.0
            comp_risk = round(sum(r["composite_risk_score"] or 0.0 for r in active_rows) / total, 1) if total > 0 else 0.0
            pipeline_json = json.dumps(pipeline_details) if pipeline_details else None

            conn.execute(
                """
                UPDATE scans SET
                    status=?, completed_at=?, total_findings=?, critical_count=?, high_count=?,
                    medium_count=?, low_count=?, average_cvss=?, average_epss=?,
                    composite_risk_score=?, error_message=?, pipeline_details=COALESCE(?, pipeline_details)
                WHERE id=?
                """,
                (status, now, total, crit, high, med, low, avg_cvss, avg_epss, comp_risk, error_msg, pipeline_json, scan_id),
            )
            conn.execute(
                "UPDATE projects SET last_scanned = ?, risk_score = ? WHERE id = ?",
                (now, comp_risk, project_id),
            )

    def _upsert_finding_score_conn(self, conn: sqlite3.Connection, **kw: Any) -> None:
        conn.execute(
            """
            INSERT INTO finding_scores (
                finding_id, cvss, epss, epss_percentile, epss_version, cisa_kev, kev_due_date,
                reachability, composite_risk, quadrant, urgency, sla_days, breach_prob,
                forecast_basis, forecast_ci_low, forecast_ci_high, fp_prob, fp_decision,
                fp_model_version, fp_explanation_json, triaged_by, triage_rationale, updated_at
            ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
            ON CONFLICT(finding_id) DO UPDATE SET
                cvss=excluded.cvss, epss=excluded.epss, epss_percentile=excluded.epss_percentile,
                epss_version=excluded.epss_version, cisa_kev=excluded.cisa_kev, kev_due_date=excluded.kev_due_date,
                reachability=excluded.reachability, composite_risk=excluded.composite_risk,
                quadrant=excluded.quadrant, urgency=excluded.urgency, sla_days=excluded.sla_days,
                breach_prob=excluded.breach_prob, forecast_basis=excluded.forecast_basis,
                fp_prob=excluded.fp_prob, fp_decision=excluded.fp_decision,
                fp_model_version=excluded.fp_model_version, fp_explanation_json=excluded.fp_explanation_json,
                triaged_by=excluded.triaged_by, triage_rationale=excluded.triage_rationale,
                updated_at=excluded.updated_at
            """,
            (
                kw["finding_id"],
                kw.get("cvss", 0.0),
                kw.get("epss", 0.0),
                kw.get("epss_percentile", 0.0),
                kw.get("epss_version"),
                1 if kw.get("cisa_kev") else 0,
                kw.get("kev_due_date"),
                kw.get("reachability", "unknown"),
                kw.get("composite_risk", 0.0),
                kw.get("quadrant", "Q3"),
                kw.get("urgency", "MEDIUM"),
                kw.get("sla_days", 30),
                kw.get("breach_prob", 0.0),
                kw.get("forecast_basis", "prior_only"),
                kw.get("forecast_ci_low", 0.0),
                kw.get("forecast_ci_high", 1.0),
                kw.get("fp_prob", 0.0),
                kw.get("fp_decision", "review_queue"),
                kw.get("fp_model_version"),
                json.dumps(kw.get("fp_explanation") or {}),
                kw.get("triaged_by"),
                kw.get("triage_rationale"),
                kw["updated_at"],
            ),
        )

    def list_scans(self, project_id: Optional[str] = None) -> List[Dict[str, Any]]:
        with self._get_conn() as conn:
            if project_id:
                rows = conn.execute(
                    "SELECT * FROM scans WHERE project_id = ? ORDER BY started_at DESC",
                    (project_id,),
                ).fetchall()
            else:
                rows = conn.execute("SELECT * FROM scans ORDER BY started_at DESC").fetchall()
            out = []
            for r in rows:
                d = dict(r)
                d["pipeline_details"] = _json_loads_safe(d.get("pipeline_details"), None)
                out.append(d)
            return out

    def get_scan(self, scan_id: str) -> Optional[Dict[str, Any]]:
        with self._get_conn() as conn:
            row = conn.execute("SELECT * FROM scans WHERE id = ?", (scan_id,)).fetchone()
            if not row:
                return None
            d = dict(row)
            d["pipeline_details"] = _json_loads_safe(d.get("pipeline_details"), None)
            return d

    def get_latest_scan(self, project_id: str) -> Optional[Dict[str, Any]]:
        with self._get_conn() as conn:
            row = conn.execute(
                "SELECT * FROM scans WHERE project_id = ? ORDER BY started_at DESC LIMIT 1",
                (project_id,),
            ).fetchone()
            if not row:
                return None
            d = dict(row)
            d["pipeline_details"] = _json_loads_safe(d.get("pipeline_details"), None)
            return d

    def create_finding(self, f: Dict[str, Any]) -> Dict[str, Any]:
        fid = f.get("id") or str(uuid.uuid4())
        now = dt.datetime.now(dt.timezone.utc).isoformat()
        pid = f["project_id"]
        scan_id = f.get("scan_id") or str(uuid.uuid4())
        fp = f.get("fingerprint") or compute_finding_fingerprint(pid, f)
        standards = f.get("standards")
        standards_str = json.dumps(standards) if isinstance(standards, (list, dict)) else str(standards or "[]")
        with self._get_conn() as conn:
            scan_exists = conn.execute("SELECT 1 FROM scans WHERE id = ?", (scan_id,)).fetchone()
            if not scan_exists:
                proj_row = conn.execute("SELECT name FROM projects WHERE id = ?", (pid,)).fetchone()
                proj_name = proj_row["name"] if proj_row else pid
                conn.execute(
                    "INSERT OR IGNORE INTO scans (id, project_id, project_name, scan_type, status, started_at) VALUES (?, ?, ?, 'ad-hoc', 'completed', ?)",
                    (scan_id, pid, proj_name, now),
                )
            conn.execute(
                """
                INSERT INTO findings (
                    id, scan_id, project_id, type, detector_id, title, description, remediation,
                    severity, cwe_id, cve_id, language, package_name, installed_version, fixed_version,
                    license, file_path, line_start, line_end, code_snippet, cvss_score, epss_score,
                    composite_risk_score, quadrant, urgency, sla_days, standards, status, author_name,
                    author_email, first_seen, last_seen, fingerprint, rule_id, cisa_kev, reachability_status
                ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                """,
                (
                    fid,
                    scan_id,
                    pid,
                    f.get("type") or "sast",
                    f.get("detector_id") or f.get("type") or "sast",
                    f.get("title") or "Finding",
                    f.get("description") or "",
                    f.get("remediation") or "",
                    (f.get("severity") or "MEDIUM").upper(),
                    f.get("cwe_id"),
                    f.get("cve_id"),
                    f.get("language") or "python",
                    f.get("package_name"),
                    f.get("installed_version"),
                    f.get("fixed_version"),
                    f.get("license"),
                    f.get("file_path") or "app.py",
                    int(f.get("line_start") or 1),
                    int(f.get("line_end") or f.get("line_start") or 1),
                    f.get("code_snippet") or "",
                    float(f.get("cvss_score") or 5.0),
                    float(f.get("epss_score") or 0.01),
                    float(f.get("composite_risk_score") or 50.0),
                    f.get("quadrant") or "Q3",
                    f.get("urgency") or "MEDIUM",
                    int(f.get("sla_days") or 30),
                    standards_str,
                    f.get("status") or "open",
                    f.get("author_name") or "Unknown",
                    f.get("author_email") or "",
                    f.get("first_seen") or now,
                    now,
                    fp,
                    f.get("rule_id"),
                    1 if f.get("cisa_kev") else 0,
                    str(f.get("reachability_status") or "UNKNOWN").upper(),
                ),
            )
        return self.get_finding_by_id(fid) or {"id": fid, **f}

    def reconcile_finding_authors(self) -> int:
        """Backfill unknown/placeholder finding authors using workspace git blame or repo committer."""
        updated_count = 0
        from nexus_ingest.git_client import GitService

        with self._get_conn() as conn:
            rows = conn.execute(
                """
                SELECT f.id, f.project_id, f.file_path, f.line_start, p.git_url, p.git_branch
                FROM findings f
                JOIN projects p ON p.id = f.project_id
                WHERE (
                    f.author_name IS NULL
                    OR f.author_name IN ('Unknown', '', 'DevOps Engineer', 'AegisSec Admin')
                    OR LOWER(COALESCE(f.author_email, '')) IN ('', 'devops@internal.net', 'admin@aegissec.local')
                )
                """
            ).fetchall()

            for row in rows:
                file_path = row["file_path"] or ""
                git_url = row["git_url"] or ""
                if not os.path.isdir(git_url):
                    continue
                try:
                    info = GitService.get_line_blame(git_url, file_path, int(row["line_start"] or 1))
                    if not info or not info.get("author_email"):
                        info = GitService.get_repo_committer(git_url)
                    a_name = info.get("author_name") or ""
                    a_email = info.get("author_email") or ""
                    if a_name and a_name not in {"Unknown", "DevOps Engineer"}:
                        matched = self.get_user_by_email(a_email) if a_email else None
                        conn.execute(
                            """
                            UPDATE findings SET
                                author_name=?, author_email=?, commit_hash=?,
                                commit_date=?, commit_message=?,
                                ticket_assigned_to=COALESCE(ticket_assigned_to, ?),
                                ticket_assigned_email=COALESCE(ticket_assigned_email, ?)
                            WHERE id=?
                            """,
                            (
                                a_name,
                                a_email,
                                info.get("commit_hash") or "HEAD",
                                info.get("commit_date") or "",
                                info.get("commit_message") or "",
                                matched["username"] if matched else None,
                                matched["email"] if matched else None,
                                row["id"],
                            ),
                        )
                        updated_count += 1
                except Exception as exc:
                    logger.debug("reconcile_finding_authors skipped %s: %s", file_path, exc)
        return updated_count

    def _hydrate_finding(self, conn: sqlite3.Connection, row: sqlite3.Row) -> Dict[str, Any]:
        item = dict(row)
        item["standards"] = _json_loads_safe(item.get("standards"), [])
        item["metadata_json"] = _json_loads_safe(item.get("metadata_json"), {})
        if item.get("author_name") is None:
            item["author_name"] = "Unknown"
        score_row = conn.execute("SELECT * FROM finding_scores WHERE finding_id = ?", (item["id"],)).fetchone()
        if score_row:
            sdict = dict(score_row)
            sdict["fp_explanation_json"] = _json_loads_safe(sdict.get("fp_explanation_json"), {})
            item["nexus_score"] = sdict
        enrich_finding_age(item)
        return item

    def list_findings(self, project_id: Optional[str] = None, scan_id: Optional[str] = None) -> List[Dict[str, Any]]:
        with self._get_conn() as conn:
            if project_id and scan_id:
                rows = conn.execute(
                    "SELECT * FROM findings WHERE project_id = ? AND scan_id = ? ORDER BY composite_risk_score DESC",
                    (project_id, scan_id),
                ).fetchall()
            elif project_id:
                rows = conn.execute(
                    "SELECT * FROM findings WHERE project_id = ? ORDER BY composite_risk_score DESC",
                    (project_id,),
                ).fetchall()
            elif scan_id:
                rows = conn.execute(
                    "SELECT * FROM findings WHERE scan_id = ? ORDER BY composite_risk_score DESC",
                    (scan_id,),
                ).fetchall()
            else:
                rows = conn.execute("SELECT * FROM findings ORDER BY composite_risk_score DESC").fetchall()
            return [self._hydrate_finding(conn, r) for r in rows]

    def get_finding_by_id(self, finding_id: str) -> Optional[Dict[str, Any]]:
        with self._get_conn() as conn:
            row = conn.execute("SELECT * FROM findings WHERE id = ?", (finding_id,)).fetchone()
            return self._hydrate_finding(conn, row) if row else None

    def update_finding_status(
        self,
        finding_id: str,
        status: str,
        ticket_key: Optional[str] = None,
        platform: Optional[str] = None,
        ticket_assigned_to: Optional[str] = None,
        ticket_assigned_email: Optional[str] = None,
    ) -> bool:
        with self._get_conn() as conn:
            if platform == "jira":
                conn.execute(
                    "UPDATE findings SET status=?, jira_key=?, ticket_assigned_to=COALESCE(?, ticket_assigned_to), ticket_assigned_email=COALESCE(?, ticket_assigned_email) WHERE id=?",
                    (status, ticket_key, ticket_assigned_to, ticket_assigned_email, finding_id),
                )
            elif platform == "zammad":
                conn.execute(
                    "UPDATE findings SET status=?, zammad_id=?, ticket_assigned_to=COALESCE(?, ticket_assigned_to), ticket_assigned_email=COALESCE(?, ticket_assigned_email) WHERE id=?",
                    (status, ticket_key, ticket_assigned_to, ticket_assigned_email, finding_id),
                )
            elif ticket_assigned_to:
                conn.execute(
                    "UPDATE findings SET status=?, ticket_assigned_to=?, ticket_assigned_email=? WHERE id=?",
                    (status, ticket_assigned_to, ticket_assigned_email, finding_id),
                )
            else:
                conn.execute("UPDATE findings SET status=? WHERE id=?", (status, finding_id))
            return True

    def update_finding_confidence(self, finding_id: str, score: float, label: str, rationale: str) -> bool:
        with self._get_conn() as conn:
            cur = conn.execute(
                """
                UPDATE findings SET
                    ai_confidence_score=?, ai_confidence_label=?, ai_confidence_rationale=?
                WHERE id=?
                """,
                (score, label, rationale, finding_id),
            )
            return cur.rowcount > 0

    def update_finding_reachability(
        self,
        finding_id: str,
        reachability_status: str,
        composite_risk_score: Optional[float] = None,
        quadrant: Optional[str] = None,
    ) -> bool:
        with self._get_conn() as conn:
            cur = conn.execute(
                """
                UPDATE findings SET
                    reachability_status = ?,
                    composite_risk_score = COALESCE(?, composite_risk_score),
                    quadrant = COALESCE(?, quadrant)
                WHERE id = ?
                """,
                (reachability_status, composite_risk_score, quadrant, finding_id),
            )
            return cur.rowcount > 0

    def delete_finding(self, finding_id: str) -> bool:
        with self._get_conn() as conn:
            cur = conn.execute("DELETE FROM findings WHERE id = ?", (finding_id,))
            return cur.rowcount > 0

    def archive_resolved_findings(self, project_id: Optional[str] = None, user_name: str = "system") -> int:
        with self._get_conn() as conn:
            if project_id:
                rows = conn.execute(
                    "SELECT id FROM findings WHERE project_id = ? AND status IN ('resolved', 'fixed', 'false_positive')",
                    (project_id,),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT id FROM findings WHERE status IN ('resolved', 'fixed', 'false_positive')"
                ).fetchall()
            count = len(rows)
            for r in rows:
                conn.execute("DELETE FROM findings WHERE id = ?", (r["id"],))
            return count

    # ── Rules & Integrations ────────────────────────────────────────────
    def list_rules(self, project_id: Optional[str] = None, include_global: bool = True) -> List[Dict[str, Any]]:
        with self._get_conn() as conn:
            if project_id:
                if include_global:
                    rows = conn.execute(
                        "SELECT * FROM custom_rules WHERE project_id = ? OR project_id IS NULL OR project_id = ''",
                        (project_id,),
                    ).fetchall()
                else:
                    rows = conn.execute("SELECT * FROM custom_rules WHERE project_id = ?", (project_id,)).fetchall()
            else:
                rows = conn.execute("SELECT * FROM custom_rules").fetchall()
            out = []
            for r in rows:
                d = dict(r)
                d["languages"] = _json_loads_safe(d.get("languages"), [])
                d["standards"] = _json_loads_safe(d.get("standards"), [])
                out.append(d)
            return out

    def get_all_rules(self, project_id: Optional[str] = None, include_global: bool = True) -> List[Dict[str, Any]]:
        return self.list_rules(project_id=project_id, include_global=include_global)

    def get_rule_by_id(self, rule_id: str) -> Optional[Dict[str, Any]]:
        with self._get_conn() as conn:
            row = conn.execute("SELECT * FROM custom_rules WHERE id = ?", (rule_id,)).fetchone()
            if not row:
                return None
            d = dict(row)
            d["languages"] = _json_loads_safe(d.get("languages"), [])
            d["standards"] = _json_loads_safe(d.get("standards"), [])
            return d

    def save_rule(self, rule: Dict[str, Any]) -> Dict[str, Any]:
        rid = rule.get("id") or f"custom-{uuid.uuid4().hex[:8]}"
        langs = json.dumps(rule.get("languages") or ["python"])
        stds = json.dumps(rule.get("standards") or [])
        with self._get_conn() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO custom_rules (
                    id, name, type, rule_category, nl_prompt, languages, severity,
                    cwe, standards, regex, description, remediation, yaml_representation,
                    is_active, project_id, project_name
                ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                """,
                (
                    rid,
                    rule.get("name") or rid,
                    rule.get("type") or "regex",
                    rule.get("rule_category") or "SAST",
                    rule.get("nl_prompt") or "",
                    langs,
                    (rule.get("severity") or "HIGH").upper(),
                    rule.get("cwe") or "CWE-20",
                    stds,
                    rule.get("regex") or "",
                    rule.get("description") or "",
                    rule.get("remediation") or "",
                    rule.get("yaml_representation") or "",
                    1 if rule.get("is_active", True) else 0,
                    rule.get("project_id"),
                    rule.get("project_name"),
                ),
            )
        return self.get_rule_by_id(rid) or {**rule, "id": rid}

    def delete_rule(self, rule_id: str) -> bool:
        with self._get_conn() as conn:
            cur = conn.execute("DELETE FROM custom_rules WHERE id = ?", (rule_id,))
            return cur.rowcount > 0

    def create_custom_rule(self, rule: Dict[str, Any]) -> Dict[str, Any]:
        return self.save_rule(rule)

    def delete_custom_rule(self, rule_id: str) -> bool:
        return self.delete_rule(rule_id)

    def get_integration(self, key: str) -> Optional[Dict[str, Any]]:
        with self._get_conn() as conn:
            row = conn.execute("SELECT value FROM integrations WHERE key = ?", (key,)).fetchone()
            return _json_loads_safe(row["value"], None) if row else None

    def set_integration(self, key: str, value: Dict[str, Any]) -> None:
        with self._get_conn() as conn:
            conn.execute(
                "INSERT OR REPLACE INTO integrations (key, value) VALUES (?, ?)",
                (key, json.dumps(value)),
            )

    # ── Sentinel Nexus Methods (Triage, Variants, Learned Rules, ML, Audit) ──
    def record_triage_event(
        self,
        *,
        finding_id: str,
        actor_type: str,
        actor_id: Optional[str],
        old_status: str,
        new_status: str,
        reason: str = "",
        evidence: Optional[dict[str, Any]] = None,
        feature_snapshot: Optional[dict[str, Any]] = None,
        label: Optional[int] = None,
        prompt_version: Optional[str] = None,
    ) -> Dict[str, Any]:
        tid = str(uuid.uuid4())
        now = dt.datetime.now(dt.timezone.utc).isoformat()
        inferred_label = label
        if inferred_label is None and actor_type == "human":
            st = new_status.lower()
            if st in {"confirmed", "fixed", "true_positive"}:
                inferred_label = 1
            elif st in {"false_positive", "suppressed", "wont_fix"}:
                inferred_label = 0
        with self._get_conn() as conn:
            conn.execute(
                """
                INSERT INTO triage_events (
                    id, finding_id, actor_type, actor_id, old_status, new_status,
                    reason, evidence_json, feature_snapshot_json, label, prompt_version, created_at
                ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)
                """,
                (
                    tid,
                    finding_id,
                    actor_type,
                    actor_id,
                    old_status,
                    new_status,
                    reason,
                    json.dumps(evidence or {}),
                    json.dumps(feature_snapshot) if feature_snapshot is not None else None,
                    inferred_label,
                    prompt_version,
                    now,
                ),
            )
        return {
            "id": tid,
            "finding_id": finding_id,
            "actor_type": actor_type,
            "actor_id": actor_id,
            "old_status": old_status,
            "new_status": new_status,
            "reason": reason,
            "evidence": evidence or {},
            "feature_snapshot": feature_snapshot,
            "label": inferred_label,
            "prompt_version": prompt_version,
            "created_at": now,
        }

    def list_triage_events(self, finding_id: str) -> List[Dict[str, Any]]:
        with self._get_conn() as conn:
            rows = conn.execute(
                "SELECT * FROM triage_events WHERE finding_id = ? ORDER BY created_at DESC",
                (finding_id,),
            ).fetchall()
            out = []
            for r in rows:
                d = dict(r)
                d["evidence"] = _json_loads_safe(d.pop("evidence_json", None), {})
                d["feature_snapshot"] = _json_loads_safe(d.pop("feature_snapshot_json", None), None)
                out.append(d)
            return out

    def list_labeled_snapshots(self) -> List[Dict[str, Any]]:
        """Return decision-time feature snapshots paired with validated labels for ML training."""
        with self._get_conn() as conn:
            rows = conn.execute(
                """
                SELECT te.*, fs.fp_explanation_json, f.severity, f.cwe_id, f.type as engine_type
                FROM triage_events te
                LEFT JOIN finding_scores fs ON fs.finding_id = te.finding_id
                LEFT JOIN findings f ON f.id = te.finding_id
                WHERE te.label IS NOT NULL
                ORDER BY te.created_at DESC
                """
            ).fetchall()
            out = []
            for r in rows:
                d = dict(r)
                d["feature_snapshot"] = _json_loads_safe(d.pop("feature_snapshot_json", None), None)
                out.append(d)
            return out

    def upsert_code_vector(
        self,
        *,
        project_id: str,
        file_path: str,
        symbol_name: str,
        ast_hash: str,
        embedding: List[float],
        snippet_preview: str = "",
    ) -> Dict[str, Any]:
        cid = hashlib.sha256(f"{project_id}|{file_path}|{symbol_name}|{ast_hash}".encode("utf-8")).hexdigest()[:32]
        now = dt.datetime.now(dt.timezone.utc).isoformat()
        with self._get_conn() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO code_vectors (
                    id, project_id, file_path, symbol_name, ast_hash, embedding_json, snippet_preview, created_at
                ) VALUES (?,?,?,?,?,?,?,?)
                """,
                (cid, project_id, file_path, symbol_name, ast_hash, json.dumps(embedding), snippet_preview[:500], now),
            )
        return {"id": cid, "project_id": project_id, "file_path": file_path, "symbol_name": symbol_name, "ast_hash": ast_hash}

    def list_code_vectors(self, project_id: str) -> List[Dict[str, Any]]:
        with self._get_conn() as conn:
            rows = conn.execute("SELECT * FROM code_vectors WHERE project_id = ?", (project_id,)).fetchall()
            out = []
            for r in rows:
                d = dict(r)
                d["embedding"] = _json_loads_safe(d.pop("embedding_json", None), [])
                out.append(d)
            return out

    def upsert_threat_intel(
        self,
        *,
        cve_id: str,
        epss: float,
        percentile: float,
        model_version: str,
        cisa_kev: bool = False,
        kev_due_date: Optional[str] = None,
        advisory_source: str = "first+cisa",
    ) -> Dict[str, Any]:
        now = dt.datetime.now(dt.timezone.utc).isoformat()
        cve = cve_id.strip().upper()
        with self._get_conn() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO threat_intel_cache (
                    cve_id, epss, percentile, model_version, cisa_kev, kev_due_date, advisory_source, updated_at
                ) VALUES (?,?,?,?,?,?,?,?)
                """,
                (cve, float(epss), float(percentile), model_version, 1 if cisa_kev else 0, kev_due_date, advisory_source, now),
            )
        return {"cve_id": cve, "epss": epss, "percentile": percentile, "model_version": model_version, "cisa_kev": cisa_kev}

    def get_threat_intel(self, cve_id: str) -> Optional[Dict[str, Any]]:
        with self._get_conn() as conn:
            row = conn.execute("SELECT * FROM threat_intel_cache WHERE cve_id = ?", (cve_id.strip().upper(),)).fetchone()
            if not row:
                return None
            d = dict(row)
            d["cisa_kev"] = bool(d.get("cisa_kev"))
            return d

    def list_threat_intel(self, limit: int = 200) -> List[Dict[str, Any]]:
        with self._get_conn() as conn:
            rows = conn.execute("SELECT * FROM threat_intel_cache ORDER BY updated_at DESC LIMIT ?", (limit,)).fetchall()
            out = []
            for r in rows:
                d = dict(r)
                d["cisa_kev"] = bool(d.get("cisa_kev"))
                out.append(d)
            return out

    def record_shadow_prediction(
        self,
        *,
        model_id: str,
        finding_id: str,
        p_false_positive: float,
        predicted_label: int,
        actual_label: Optional[int] = None,
    ) -> Dict[str, Any]:
        sid = str(uuid.uuid4())
        now = dt.datetime.now(dt.timezone.utc).isoformat()
        with self._get_conn() as conn:
            conn.execute(
                """
                INSERT INTO shadow_predictions (id, model_id, finding_id, p_false_positive, predicted_label, actual_label, created_at)
                VALUES (?,?,?,?,?,?,?)
                """,
                (sid, model_id, finding_id, float(p_false_positive), int(predicted_label), actual_label, now),
            )
        return {"id": sid, "model_id": model_id, "finding_id": finding_id, "p_false_positive": p_false_positive}

    def list_shadow_predictions(self, model_id: Optional[str] = None, limit: int = 500) -> List[Dict[str, Any]]:
        with self._get_conn() as conn:
            if model_id:
                rows = conn.execute(
                    "SELECT * FROM shadow_predictions WHERE model_id = ? ORDER BY created_at DESC LIMIT ?",
                    (model_id, limit),
                ).fetchall()
            else:
                rows = conn.execute("SELECT * FROM shadow_predictions ORDER BY created_at DESC LIMIT ?", (limit,)).fetchall()
            return [dict(r) for r in rows]

    def save_variant(
        self,
        *,
        root_finding_id: str,
        project_id: str,
        file_path: str,
        start_line: int,
        end_line: int,
        match_tier: str,
        similarity: float,
        candidate_finding_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        vid = str(uuid.uuid4())
        now = dt.datetime.now(dt.timezone.utc).isoformat()
        with self._get_conn() as conn:
            conn.execute(
                """
                INSERT INTO variants (
                    id, root_finding_id, candidate_finding_id, project_id, file_path,
                    start_line, end_line, match_tier, similarity, created_at
                ) VALUES (?,?,?,?,?,?,?,?,?,?)
                """,
                (vid, root_finding_id, candidate_finding_id, project_id, file_path, start_line, end_line, match_tier, similarity, now),
            )
        return {
            "id": vid,
            "root_finding_id": root_finding_id,
            "candidate_finding_id": candidate_finding_id,
            "project_id": project_id,
            "file_path": file_path,
            "start_line": start_line,
            "end_line": end_line,
            "match_tier": match_tier,
            "similarity": similarity,
            "confirmed": None,
            "created_at": now,
        }

    def list_variants(self, root_finding_id: Optional[str] = None, project_id: Optional[str] = None) -> List[Dict[str, Any]]:
        with self._get_conn() as conn:
            if root_finding_id:
                rows = conn.execute(
                    "SELECT * FROM variants WHERE root_finding_id = ? ORDER BY similarity DESC",
                    (root_finding_id,),
                ).fetchall()
            elif project_id:
                rows = conn.execute(
                    "SELECT * FROM variants WHERE project_id = ? ORDER BY similarity DESC",
                    (project_id,),
                ).fetchall()
            else:
                rows = conn.execute("SELECT * FROM variants ORDER BY created_at DESC").fetchall()
            return [dict(r) for r in rows]

    def confirm_variant(self, variant_id: str, confirmed: bool, reviewer_id: str) -> bool:
        with self._get_conn() as conn:
            cur = conn.execute(
                "UPDATE variants SET confirmed = ?, reviewer_id = ? WHERE id = ?",
                (1 if confirmed else 0, reviewer_id, variant_id),
            )
            return cur.rowcount > 0

    def upsert_project_memory(
        self,
        *,
        project_id: str,
        kind: str,
        pattern_key: str,
        verdict_summary: str,
    ) -> Dict[str, Any]:
        now = dt.datetime.now(dt.timezone.utc).isoformat()
        with self._get_conn() as conn:
            row = conn.execute(
                "SELECT id, evidence_count FROM project_memories WHERE project_id = ? AND kind = ? AND pattern_key = ?",
                (project_id, kind, pattern_key),
            ).fetchone()
            if row:
                new_cnt = int(row["evidence_count"]) + 1
                conn.execute(
                    "UPDATE project_memories SET verdict_summary = ?, evidence_count = ?, updated_at = ? WHERE id = ?",
                    (verdict_summary, new_cnt, now, row["id"]),
                )
                mid = row["id"]
                cnt = new_cnt
            else:
                mid = str(uuid.uuid4())
                cnt = 1
                conn.execute(
                    """
                    INSERT INTO project_memories (id, project_id, kind, pattern_key, verdict_summary, evidence_count, updated_at)
                    VALUES (?,?,?,?,?,?,?)
                    """,
                    (mid, project_id, kind, pattern_key, verdict_summary, cnt, now),
                )
        return {
            "id": mid,
            "project_id": project_id,
            "kind": kind,
            "pattern_key": pattern_key,
            "verdict_summary": verdict_summary,
            "evidence_count": cnt,
            "updated_at": now,
        }

    def list_project_memories(self, project_id: str, limit: int = 10) -> List[Dict[str, Any]]:
        with self._get_conn() as conn:
            rows = conn.execute(
                "SELECT * FROM project_memories WHERE project_id = ? ORDER BY evidence_count DESC, updated_at DESC LIMIT ?",
                (project_id, limit),
            ).fetchall()
            return [dict(r) for r in rows]

    def delete_project_memory(self, project_id: str, memory_id: str) -> bool:
        with self._get_conn() as conn:
            cur = conn.execute(
                "DELETE FROM project_memories WHERE project_id = ? AND id = ?",
                (project_id, memory_id),
            )
            return cur.rowcount > 0

    def link_variant_finding(self, variant_id: str, candidate_finding_id: str) -> bool:
        with self._get_conn() as conn:
            cur = conn.execute(
                "UPDATE variants SET candidate_finding_id = ? WHERE id = ?",
                (candidate_finding_id, variant_id),
            )
            return cur.rowcount > 0

    def save_promoted_finding(self, finding_dict: Dict[str, Any]) -> Dict[str, Any]:
        """Persist a single promoted Finding (e.g., confirmed variant) into findings cleanly."""
        now = dt.datetime.now(dt.timezone.utc).isoformat()
        fid = finding_dict.get("id") or f"FND-VAR-{uuid.uuid4().hex[:8].upper()}"
        scan_id = finding_dict.get("scan_id") or ""
        project_id = finding_dict.get("project_id") or ""
        meta = dict(finding_dict.get("details") or finding_dict.get("metadata") or {})
        meta.setdefault("origin", finding_dict.get("origin") or "variant")
        meta.setdefault("variant_of", finding_dict.get("variant_of"))
        with self._get_conn() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO findings (
                    id, scan_id, project_id, type, detector_id, title, description, remediation,
                    severity, cwe_id, cve_id, language, file_path, line_start, line_end,
                    code_snippet, snippet_hash, cvss_score, epss_score, composite_risk_score, quadrant,
                    urgency, sla_days, standards, status, first_seen, last_seen,
                    fingerprint, rule_id, metadata_json
                ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                """,
                (
                    fid,
                    scan_id,
                    project_id,
                    finding_dict.get("type") or "sast",
                    finding_dict.get("detector_id") or "variant",
                    finding_dict.get("title") or "Promoted Variant Finding",
                    finding_dict.get("description") or "",
                    finding_dict.get("remediation") or "",
                    str(finding_dict.get("severity") or "HIGH").upper(),
                    finding_dict.get("cwe_id") or finding_dict.get("cwe"),
                    finding_dict.get("cve_id") or finding_dict.get("cve"),
                    finding_dict.get("language"),
                    finding_dict.get("file_path") or "unknown",
                    int(finding_dict.get("line_start") or 1),
                    int(finding_dict.get("line_end") or 1),
                    finding_dict.get("code_snippet") or "",
                    finding_dict.get("snippet_hash") or "",
                    finding_dict.get("cvss_score"),
                    finding_dict.get("epss_score"),
                    finding_dict.get("composite_risk_score"),
                    finding_dict.get("quadrant"),
                    finding_dict.get("urgency"),
                    finding_dict.get("sla_days"),
                    json.dumps(finding_dict.get("standards") or []),
                    finding_dict.get("status") or "open",
                    now,
                    now,
                    finding_dict.get("fingerprint") or fid,
                    finding_dict.get("rule_id") or "variant",
                    json.dumps(meta),
                ),
            )
        return self.get_finding_by_id(fid) or {**finding_dict, "id": fid}

    def evaluate_and_retire_learned_rules(
        self,
        *,
        min_reviews: int = 20,
        min_precision: float = 0.50,
    ) -> List[Dict[str, Any]]:
        """Auto-retire active/promoted learned rules whose human-reviewed precision drops below 50% after >= 20 reviews (Sec 10.3)."""
        retired: List[Dict[str, Any]] = []
        active_rules = self.list_learned_rules(status="promoted") + self.list_learned_rules(status="active")
        if not active_rules:
            return retired
        tp_statuses = {"fixed", "resolved", "accepted_risk", "triaged", "confirmed", "in_progress"}
        with self._get_conn() as conn:
            for lr in active_rules:
                rows = conn.execute(
                    "SELECT status FROM findings WHERE rule_id = ?",
                    (lr["id"],),
                ).fetchall()
                tp = sum(1 for r in rows if str(r["status"] or "").lower() in tp_statuses)
                fp = sum(1 for r in rows if str(r["status"] or "").lower() == "false_positive")
                total_reviewed = tp + fp
                if total_reviewed == 0:
                    continue
                precision = round(tp / total_reviewed, 4)
                if total_reviewed >= min_reviews and precision < min_precision:
                    conn.execute(
                        "UPDATE learned_rules SET status = 'retired', precision_eval = ? WHERE id = ?",
                        (precision, lr["id"]),
                    )
                    retired.append({"rule_id": lr["id"], "reviews": total_reviewed, "precision": precision, "status": "retired"})
                else:
                    conn.execute(
                        "UPDATE learned_rules SET precision_eval = ? WHERE id = ?",
                        (precision, lr["id"]),
                    )
        return retired

    def save_learned_rule(self, rule: Dict[str, Any]) -> Dict[str, Any]:
        rid = rule.get("id") or f"lr-{uuid.uuid4().hex[:10]}"
        now = dt.datetime.now(dt.timezone.utc).isoformat()
        with self._get_conn() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO learned_rules (
                    id, org_id, project_id, source_finding_id, name, yaml_body,
                    pattern_regex, language, status, precision_eval, created_by, created_at
                ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)
                """,
                (
                    rid,
                    rule.get("org_id") or "org_default",
                    rule.get("project_id"),
                    rule.get("source_finding_id"),
                    rule.get("name") or rid,
                    rule.get("yaml_body") or "",
                    rule.get("pattern_regex") or "",
                    rule.get("language") or "python",
                    rule.get("status") or "candidate",
                    rule.get("precision_eval"),
                    rule.get("created_by") or "system",
                    rule.get("created_at") or now,
                ),
            )
            row = conn.execute("SELECT * FROM learned_rules WHERE id = ?", (rid,)).fetchone()
            return dict(row) if row else {**rule, "id": rid}

    def list_learned_rules(self, org_id: Optional[str] = None, status: Optional[str] = None) -> List[Dict[str, Any]]:
        with self._get_conn() as conn:
            sql = "SELECT * FROM learned_rules WHERE 1=1"
            params: list[Any] = []
            if org_id:
                sql += " AND org_id = ?"
                params.append(org_id)
            if status:
                sql += " AND status = ?"
                params.append(status)
            sql += " ORDER BY created_at DESC"
            return [dict(r) for r in conn.execute(sql, params).fetchall()]

    def update_learned_rule_status(self, rule_id: str, status: str, precision_eval: Optional[float] = None) -> bool:
        with self._get_conn() as conn:
            cur = conn.execute(
                "UPDATE learned_rules SET status = ?, precision_eval = COALESCE(?, precision_eval) WHERE id = ?",
                (status, precision_eval, rule_id),
            )
            return cur.rowcount > 0

    def create_incident_link(
        self,
        *,
        project_id: str,
        finding_id: Optional[str] = None,
        cve: Optional[str] = None,
        source: str = "manual",
        incident_ref: Optional[str] = None,
    ) -> Dict[str, Any]:
        iid = str(uuid.uuid4())
        now = dt.datetime.now(dt.timezone.utc).isoformat()
        with self._get_conn() as conn:
            conn.execute(
                """
                INSERT INTO incident_links (id, finding_id, project_id, cve, exploited_at, source, incident_ref, created_at)
                VALUES (?,?,?,?,?,?,?,?)
                """,
                (iid, finding_id, project_id, cve, now, source, incident_ref, now),
            )
        return {
            "id": iid,
            "finding_id": finding_id,
            "project_id": project_id,
            "cve": cve,
            "exploited_at": now,
            "source": source,
            "incident_ref": incident_ref,
            "created_at": now,
        }

    def list_incident_links(self, project_id: Optional[str] = None) -> List[Dict[str, Any]]:
        with self._get_conn() as conn:
            if project_id:
                rows = conn.execute(
                    "SELECT * FROM incident_links WHERE project_id = ? ORDER BY exploited_at DESC",
                    (project_id,),
                ).fetchall()
            else:
                rows = conn.execute("SELECT * FROM incident_links ORDER BY exploited_at DESC").fetchall()
            return [dict(r) for r in rows]

    def count_incident_links(self, project_id: Optional[str] = None) -> int:
        with self._get_conn() as conn:
            if project_id:
                row = conn.execute("SELECT COUNT(*) as c FROM incident_links WHERE project_id = ?", (project_id,)).fetchone()
            else:
                row = conn.execute("SELECT COUNT(*) as c FROM incident_links").fetchone()
            return int(row["c"]) if row else 0

    def register_model(
        self,
        *,
        name: str,
        version: str,
        artifact_uri: Optional[str] = None,
        metrics: Optional[dict[str, Any]] = None,
        active: bool = False,
    ) -> Dict[str, Any]:
        mid = f"{name}:{version}"
        now = dt.datetime.now(dt.timezone.utc).isoformat()
        with self._get_conn() as conn:
            if active:
                conn.execute("UPDATE model_registry SET active = 0 WHERE name = ?", (name,))
            conn.execute(
                """
                INSERT OR REPLACE INTO model_registry (id, name, version, artifact_uri, metrics_json, active, created_at)
                VALUES (?,?,?,?,?,?,?)
                """,
                (mid, name, version, artifact_uri, json.dumps(metrics or {}), 1 if active else 0, now),
            )
        return {
            "id": mid,
            "name": name,
            "version": version,
            "artifact_uri": artifact_uri,
            "metrics": metrics or {},
            "active": active,
            "created_at": now,
        }

    def list_models(self, name: Optional[str] = None) -> List[Dict[str, Any]]:
        with self._get_conn() as conn:
            if name:
                rows = conn.execute("SELECT * FROM model_registry WHERE name = ? ORDER BY created_at DESC", (name,)).fetchall()
            else:
                rows = conn.execute("SELECT * FROM model_registry ORDER BY created_at DESC").fetchall()
            out = []
            for r in rows:
                d = dict(r)
                d["metrics"] = _json_loads_safe(d.pop("metrics_json", None), {})
                d["active"] = bool(d.get("active"))
                out.append(d)
            return out

    def get_active_model(self, name: str) -> Optional[Dict[str, Any]]:
        with self._get_conn() as conn:
            row = conn.execute(
                "SELECT * FROM model_registry WHERE name = ? AND active = 1 ORDER BY created_at DESC LIMIT 1",
                (name,),
            ).fetchone()
            if not row:
                return None
            d = dict(row)
            d["metrics"] = _json_loads_safe(d.pop("metrics_json", None), {})
            d["active"] = bool(d.get("active"))
            return d

    def promote_model(self, model_id: str) -> bool:
        with self._get_conn() as conn:
            row = conn.execute("SELECT name FROM model_registry WHERE id = ?", (model_id,)).fetchone()
            if not row:
                return False
            conn.execute("UPDATE model_registry SET active = 0 WHERE name = ?", (row["name"],))
            conn.execute("UPDATE model_registry SET active = 1 WHERE id = ?", (model_id,))
            return True

    def append_audit_log(
        self,
        *,
        event_type: str,
        user: str,
        details: Any,
        org_id: str = "org_default",
        user_id: Optional[str] = None,
        action: Optional[str] = None,
        target_type: Optional[str] = None,
        target_id: Optional[str] = None,
        finding_id: Optional[str] = None,
        project_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        aid = str(uuid.uuid4())
        now = dt.datetime.now(dt.timezone.utc).isoformat()
        details_str = details if isinstance(details, str) else json.dumps(details, sort_keys=True)
        with self._get_conn() as conn:
            prev_row = conn.execute(
                "SELECT cryptographic_seal FROM audit_logs WHERE org_id = ? ORDER BY rowid DESC LIMIT 1",
                (org_id,),
            ).fetchone()
            prev_hash = prev_row["cryptographic_seal"] if prev_row else ("0" * 64)
            payload = f"{prev_hash}|{aid}|{org_id}|{event_type}|{user}|{details_str}|{now}"
            entry_hash = hashlib.sha256(payload.encode("utf-8")).hexdigest()
            conn.execute(
                """
                INSERT INTO audit_logs (
                    id, org_id, user_id, event_type, action, target_type, target_id,
                    finding_id, project_id, user, details, timestamp, prev_hash, cryptographic_seal
                ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                """,
                (
                    aid,
                    org_id,
                    user_id,
                    event_type,
                    action or event_type,
                    target_type,
                    target_id,
                    finding_id,
                    project_id,
                    user,
                    details_str,
                    now,
                    prev_hash,
                    entry_hash,
                ),
            )
        return {
            "id": aid,
            "org_id": org_id,
            "user_id": user_id,
            "event_type": event_type,
            "action": action or event_type,
            "target_type": target_type,
            "target_id": target_id,
            "finding_id": finding_id,
            "project_id": project_id,
            "user": user,
            "details": details,
            "timestamp": now,
            "prev_hash": prev_hash,
            "cryptographic_seal": entry_hash,
        }

    def list_audit_logs(self, org_id: Optional[str] = None, limit: int = 200) -> List[Dict[str, Any]]:
        with self._get_conn() as conn:
            if org_id:
                rows = conn.execute(
                    "SELECT * FROM audit_logs WHERE org_id = ? ORDER BY rowid DESC LIMIT ?",
                    (org_id, limit),
                ).fetchall()
            else:
                rows = conn.execute("SELECT * FROM audit_logs ORDER BY rowid DESC LIMIT ?", (limit,)).fetchall()
            out = []
            for r in rows:
                d = dict(r)
                d["details_parsed"] = _json_loads_safe(d.get("details"), d.get("details"))
                out.append(d)
            return out

    def verify_audit_chain(self, org_id: str = "org_default") -> tuple[bool, int]:
        with self._get_conn() as conn:
            rows = conn.execute(
                "SELECT * FROM audit_logs WHERE org_id = ? ORDER BY rowid ASC",
                (org_id,),
            ).fetchall()
            expected_prev = "0" * 64
            for idx, r in enumerate(rows):
                payload = f"{expected_prev}|{r['id']}|{r['org_id']}|{r['event_type']}|{r['user']}|{r['details']}|{r['timestamp']}"
                expected_hash = hashlib.sha256(payload.encode("utf-8")).hexdigest()
                if r["prev_hash"] != expected_prev or r["cryptographic_seal"] != expected_hash:
                    return False, idx
                expected_prev = r["cryptographic_seal"]
            return True, len(rows)


NexusSQLiteStore = SentinelDB
db = SentinelDB()
