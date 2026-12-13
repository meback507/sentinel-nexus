"""PostgreSQL Row-Level Security (RLS) definitions and centralized AuthorizationPolicy."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Iterable, Optional

from sqlalchemy import text
from sqlalchemy.orm import Session


POSTGRES_RLS_STATEMENTS: list[str] = [
    # Enable RLS on all tenant/project-scoped tables
    "ALTER TABLE projects ENABLE ROW LEVEL SECURITY;",
    "ALTER TABLE scans ENABLE ROW LEVEL SECURITY;",
    "ALTER TABLE findings ENABLE ROW LEVEL SECURITY;",
    "ALTER TABLE finding_scores ENABLE ROW LEVEL SECURITY;",
    "ALTER TABLE triage_events ENABLE ROW LEVEL SECURITY;",
    "ALTER TABLE variants ENABLE ROW LEVEL SECURITY;",
    "ALTER TABLE code_vectors ENABLE ROW LEVEL SECURITY;",
    "ALTER TABLE project_memories ENABLE ROW LEVEL SECURITY;",
    "ALTER TABLE audit_log ENABLE ROW LEVEL SECURITY;",
    # Projects policy
    """
    DROP POLICY IF EXISTS nexus_projects_isolation ON projects;
    CREATE POLICY nexus_projects_isolation ON projects
      USING (
        org_id = current_setting('app.org_id', true)
        AND (
          current_setting('app.role', true) IN ('admin', 'secops', 'auditor')
          OR id IN (
            SELECT project_id FROM project_members
            WHERE user_id = current_setting('app.user_id', true)
          )
        )
      );
    """.strip(),
    # Scans policy
    """
    DROP POLICY IF EXISTS nexus_scans_isolation ON scans;
    CREATE POLICY nexus_scans_isolation ON scans
      USING (
        current_setting('app.role', true) IN ('admin', 'secops', 'auditor')
        OR project_id IN (
          SELECT project_id FROM project_members
          WHERE user_id = current_setting('app.user_id', true)
        )
      );
    """.strip(),
    # Findings policy (membership OR direct author attribution within same org)
    """
    DROP POLICY IF EXISTS nexus_findings_isolation ON findings;
    CREATE POLICY nexus_findings_isolation ON findings
      USING (
        current_setting('app.role', true) IN ('admin', 'secops', 'auditor')
        OR project_id IN (
          SELECT project_id FROM project_members
          WHERE user_id = current_setting('app.user_id', true)
        )
        OR lower(COALESCE(author_email, '')) = lower(current_setting('app.user_email', true))
      );
    """.strip(),
    # Audit log policy
    """
    DROP POLICY IF EXISTS nexus_audit_isolation ON audit_log;
    CREATE POLICY nexus_audit_isolation ON audit_log
      USING (
        org_id = current_setting('app.org_id', true)
        AND current_setting('app.role', true) IN ('admin', 'secops', 'auditor')
      );
    """.strip(),
]


def set_rls_context(
    session: Session,
    *,
    user_id: str,
    role: str,
    org_id: str = "org_default",
    user_email: str = "",
) -> None:
    """Bind per-transaction PostgreSQL session settings for RLS policies."""
    dialect_name = session.bind.dialect.name if session.bind is not None else "sqlite"
    if dialect_name != "postgresql":
        return
    session.execute(
        text(
            "SELECT set_config('app.user_id', :uid, true), "
            "set_config('app.role', :role, true), "
            "set_config('app.org_id', :org, true), "
            "set_config('app.user_email', :email, true)"
        ),
        {"uid": user_id, "role": role, "org": org_id, "email": user_email},
    )


def apply_postgres_rls(session: Session) -> None:
    """Execute RLS DDL statements on PostgreSQL connections."""
    dialect_name = session.bind.dialect.name if session.bind is not None else "sqlite"
    if dialect_name != "postgresql":
        return
    for stmt in POSTGRES_RLS_STATEMENTS:
        session.execute(text(stmt))


@dataclass(frozen=True)
class ActorContext:
    """Normalized principal extracted from verified JWT/OIDC session."""

    user_id: str
    username: str
    email: str
    role: str
    org_id: str = "org_default"
    assigned_projects: tuple[str, ...] = field(default_factory=tuple)

    @property
    def normalized_role(self) -> str:
        role = (self.role or "developer").strip().lower()
        return {
            "user": "developer",
            "dev": "developer",
            "viewer": "auditor",
            "readonly": "auditor",
        }.get(role, role)


class AuthorizationPolicy:
    """Single centralized policy matrix enforced by API dependencies and stores."""

    ACTION_ROLES: dict[str, set[str]] = {
        "projects:read": {"admin", "secops", "auditor", "developer"},
        "projects:write": {"admin", "secops"},
        "scans:trigger": {"admin", "secops", "developer"},
        "scans:read": {"admin", "secops", "auditor", "developer"},
        "findings:read": {"admin", "secops", "auditor", "developer"},
        "findings:triage": {"admin", "secops", "developer"},
        "findings:override_safety": {"admin", "secops"},
        "rules:read": {"admin", "secops", "auditor", "developer"},
        "rules:write": {"admin", "secops"},
        "fix:propose": {"admin", "secops", "developer"},
        "fix:apply": {"admin", "secops"},
        "models:admin": {"admin", "secops"},
        "integrations:read": {"admin", "secops", "auditor"},
        "integrations:write": {"admin"},
        "audit:read": {"admin", "secops", "auditor"},
        "users:admin": {"admin"},
    }

    @classmethod
    def can_perform(cls, actor: ActorContext, action: str) -> bool:
        allowed = cls.ACTION_ROLES.get(action)
        if allowed is None:
            return False
        return actor.normalized_role in allowed

    @classmethod
    def can_access_project(
        cls,
        actor: ActorContext,
        project_id: str,
        *,
        project_org_id: str = "org_default",
    ) -> bool:
        if actor.org_id != project_org_id:
            return False
        role = actor.normalized_role
        if role in {"admin", "secops", "auditor"}:
            return True
        if role == "developer":
            return project_id in set(actor.assigned_projects)
        return False

    @classmethod
    def can_access_finding(
        cls,
        actor: ActorContext,
        finding: dict[str, Any],
        *,
        action: str = "findings:read",
        project_org_id: str = "org_default",
    ) -> bool:
        if not cls.can_perform(actor, action):
            return False
        if actor.org_id != finding.get("org_id", project_org_id):
            return False
        role = actor.normalized_role
        if role in {"admin", "secops"}:
            return True
        if role == "auditor":
            return action == "findings:read"
        if role == "developer":
            proj_id = str(finding.get("project_id") or "")
            if proj_id and proj_id in set(actor.assigned_projects):
                return True
            actor_email = (actor.email or "").strip().lower()
            finding_email = (finding.get("author_email") or "").strip().lower()
            assigned_email = (finding.get("ticket_assigned_email") or "").strip().lower()
            if actor_email and actor_email in {finding_email, assigned_email}:
                return True
            actor_user = (actor.username or "").strip().lower()
            finding_author = (finding.get("author_name") or "").strip().lower()
            assigned_to = (finding.get("ticket_assigned_to") or "").strip().lower()
            return bool(actor_user and actor_user in {finding_author, assigned_to})
        return False

    @classmethod
    def filter_projects(cls, actor: ActorContext, projects: Iterable[dict[str, Any]]) -> list[dict[str, Any]]:
        return [
            p for p in projects
            if cls.can_access_project(actor, str(p.get("id", "")), project_org_id=str(p.get("org_id", "org_default")))
        ]

    @classmethod
    def filter_findings(cls, actor: ActorContext, findings: Iterable[dict[str, Any]]) -> list[dict[str, Any]]:
        return [f for f in findings if cls.can_access_finding(actor, f, action="findings:read")]
