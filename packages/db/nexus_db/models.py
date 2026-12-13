"""SQLAlchemy 2.0 ORM models for Sentinel Nexus (PostgreSQL + pgvector and SQLite compatible)."""

from __future__ import annotations

import datetime as dt
from typing import Any, Optional

from sqlalchemy import (
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    JSON,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column


def _utcnow() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


class Base(DeclarativeBase):
    """Declarative base for all Sentinel Nexus relational tables."""


class Org(Base):
    __tablename__ = "orgs"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    created_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)


class User(Base):
    __tablename__ = "users"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    org_id: Mapped[str] = mapped_column(String(64), ForeignKey("orgs.id", ondelete="CASCADE"), nullable=False, index=True)
    username: Mapped[str] = mapped_column(String(128), unique=True, nullable=False)
    email: Mapped[str] = mapped_column(String(255), unique=True, nullable=False, index=True)
    role: Mapped[str] = mapped_column(String(32), nullable=False, default="developer")
    password_hash: Mapped[str] = mapped_column(Text, nullable=False)
    external_sub: Mapped[Optional[str]] = mapped_column(String(255), unique=True, nullable=True)
    created_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)


class Project(Base):
    __tablename__ = "projects"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    org_id: Mapped[str] = mapped_column(String(64), ForeignKey("orgs.id", ondelete="CASCADE"), nullable=False, index=True)
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    description: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    repo_url: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    default_branch: Mapped[str] = mapped_column(String(128), default="main", nullable=False)
    llm_policy: Mapped[str] = mapped_column(String(32), default="redacted", nullable=False)
    criticality: Mapped[float] = mapped_column(Float, default=1.0, nullable=False)
    exposure: Mapped[str] = mapped_column(String(32), default="internal", nullable=False)
    data_sensitivity: Mapped[str] = mapped_column(String(32), default="internal", nullable=False)
    created_by: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    last_scanned: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    risk_score: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    created_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)


class ProjectMember(Base):
    __tablename__ = "project_members"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    project_id: Mapped[str] = mapped_column(String(64), ForeignKey("projects.id", ondelete="CASCADE"), nullable=False)
    user_id: Mapped[str] = mapped_column(String(64), ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    role: Mapped[str] = mapped_column(String(32), default="member", nullable=False)
    assigned_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)

    __table_args__ = (
        UniqueConstraint("project_id", "user_id", name="uq_project_member"),
        Index("ix_project_members_project_user", "project_id", "user_id"),
    )


class Scan(Base):
    __tablename__ = "scans"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    project_id: Mapped[str] = mapped_column(String(64), ForeignKey("projects.id", ondelete="CASCADE"), nullable=False, index=True)
    project_name: Mapped[str] = mapped_column(String(255), nullable=False)
    scan_type: Mapped[str] = mapped_column(String(32), default="full", nullable=False)
    ref: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    commit_sha: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    status: Mapped[str] = mapped_column(String(32), default="queued", nullable=False)
    summary_json: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    pipeline_details_json: Mapped[Optional[dict[str, Any]]] = mapped_column(JSON, nullable=True)
    error_message: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    started_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)
    finished_at: Mapped[Optional[dt.datetime]] = mapped_column(DateTime(timezone=True), nullable=True)


class Finding(Base):
    __tablename__ = "findings"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    project_id: Mapped[str] = mapped_column(String(64), ForeignKey("projects.id", ondelete="CASCADE"), nullable=False, index=True)
    scan_id: Mapped[str] = mapped_column(String(64), ForeignKey("scans.id", ondelete="CASCADE"), nullable=False, index=True)
    fingerprint: Mapped[str] = mapped_column(String(64), nullable=False)
    detector_id: Mapped[str] = mapped_column(String(64), nullable=False)
    rule_id: Mapped[str] = mapped_column(String(128), nullable=False)
    finding_type: Mapped[str] = mapped_column(String(32), default="sast", nullable=False)
    title: Mapped[str] = mapped_column(Text, nullable=False)
    description: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    remediation: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    language: Mapped[str] = mapped_column(String(32), default="unknown", nullable=False)
    file_path: Mapped[str] = mapped_column(Text, nullable=False)
    start_line: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    end_line: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    snippet_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    code_snippet: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    cwe: Mapped[Optional[str]] = mapped_column(String(32), nullable=True)
    cve: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    raw_severity: Mapped[str] = mapped_column(String(16), nullable=False)
    status: Mapped[str] = mapped_column(String(32), default="open", nullable=False)
    author_email: Mapped[Optional[str]] = mapped_column(String(255), nullable=True, index=True)
    author_name: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    commit_sha: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    jira_key: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    zammad_id: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    ticket_assigned_to: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    ticket_assigned_email: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    first_seen: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)
    last_seen: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)
    metadata_json: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)

    __table_args__ = (
        UniqueConstraint("project_id", "fingerprint", name="uq_finding_project_fp"),
        Index("ix_findings_project_status", "project_id", "status"),
    )


class FindingScore(Base):
    __tablename__ = "finding_scores"

    finding_id: Mapped[str] = mapped_column(String(64), ForeignKey("findings.id", ondelete="CASCADE"), primary_key=True)
    cvss: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    epss: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    epss_percentile: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    epss_version: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    cisa_kev: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    kev_due_date: Mapped[Optional[str]] = mapped_column(String(32), nullable=True)
    reachability: Mapped[str] = mapped_column(String(32), default="unknown", nullable=False)
    composite_risk: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    quadrant: Mapped[str] = mapped_column(String(16), default="Q3", nullable=False)
    urgency: Mapped[str] = mapped_column(String(32), default="MEDIUM", nullable=False)
    sla_days: Mapped[int] = mapped_column(Integer, default=30, nullable=False)
    breach_prob: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    forecast_basis: Mapped[str] = mapped_column(String(32), default="prior_only", nullable=False)
    forecast_ci_low: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    forecast_ci_high: Mapped[float] = mapped_column(Float, default=1.0, nullable=False)
    fp_prob: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    fp_decision: Mapped[str] = mapped_column(String(32), default="review_queue", nullable=False)
    fp_model_version: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    fp_explanation_json: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    triaged_by: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    triage_rationale: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    updated_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)


class TriageEvent(Base):
    __tablename__ = "triage_events"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    finding_id: Mapped[str] = mapped_column(String(64), ForeignKey("findings.id", ondelete="CASCADE"), nullable=False, index=True)
    actor_type: Mapped[str] = mapped_column(String(32), nullable=False)  # human | ml | llm | policy
    actor_id: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    old_status: Mapped[str] = mapped_column(String(32), nullable=False)
    new_status: Mapped[str] = mapped_column(String(32), nullable=False)
    reason: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    evidence_json: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    prompt_version: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    created_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)


class VariantRecord(Base):
    __tablename__ = "variants"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    root_finding_id: Mapped[str] = mapped_column(String(64), ForeignKey("findings.id", ondelete="CASCADE"), nullable=False, index=True)
    candidate_finding_id: Mapped[Optional[str]] = mapped_column(String(64), ForeignKey("findings.id", ondelete="SET NULL"), nullable=True)
    project_id: Mapped[str] = mapped_column(String(64), ForeignKey("projects.id", ondelete="CASCADE"), nullable=False, index=True)
    file_path: Mapped[str] = mapped_column(Text, nullable=False)
    start_line: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    end_line: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    match_tier: Mapped[str] = mapped_column(String(16), nullable=False)  # T1 | T2 | T3
    similarity: Mapped[float] = mapped_column(Float, nullable=False)
    confirmed: Mapped[Optional[bool]] = mapped_column(Boolean, nullable=True)
    reviewer_id: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    created_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)


class CodeVector(Base):
    __tablename__ = "code_vectors"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    project_id: Mapped[str] = mapped_column(String(64), ForeignKey("projects.id", ondelete="CASCADE"), nullable=False, index=True)
    file_path: Mapped[str] = mapped_column(Text, nullable=False)
    symbol_name: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    ast_hash: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    embedding_json: Mapped[list[float]] = mapped_column(JSON, default=list, nullable=False)
    snippet_preview: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    created_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)


class LearnedRule(Base):
    __tablename__ = "learned_rules"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    org_id: Mapped[str] = mapped_column(String(64), ForeignKey("orgs.id", ondelete="CASCADE"), nullable=False, index=True)
    project_id: Mapped[Optional[str]] = mapped_column(String(64), ForeignKey("projects.id", ondelete="CASCADE"), nullable=True)
    source_finding_id: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    yaml_body: Mapped[str] = mapped_column(Text, nullable=False)
    pattern_regex: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    language: Mapped[str] = mapped_column(String(32), default="python", nullable=False)
    status: Mapped[str] = mapped_column(String(32), default="candidate", nullable=False)
    precision_eval: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    created_by: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    created_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)


class ProjectMemoryRecord(Base):
    __tablename__ = "project_memories"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    project_id: Mapped[str] = mapped_column(String(64), ForeignKey("projects.id", ondelete="CASCADE"), nullable=False, index=True)
    kind: Mapped[str] = mapped_column(String(64), nullable=False)
    pattern_key: Mapped[str] = mapped_column(String(255), nullable=False)
    verdict_summary: Mapped[str] = mapped_column(Text, nullable=False)
    evidence_count: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    updated_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)


class IncidentLink(Base):
    __tablename__ = "incident_links"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    finding_id: Mapped[Optional[str]] = mapped_column(String(64), ForeignKey("findings.id", ondelete="SET NULL"), nullable=True, index=True)
    project_id: Mapped[str] = mapped_column(String(64), ForeignKey("projects.id", ondelete="CASCADE"), nullable=False, index=True)
    cve: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    exploited_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)
    source: Mapped[str] = mapped_column(String(64), default="manual", nullable=False)
    incident_ref: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    created_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)


class ModelRegistryRecord(Base):
    __tablename__ = "model_registry"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    name: Mapped[str] = mapped_column(String(128), nullable=False)
    version: Mapped[str] = mapped_column(String(64), nullable=False)
    artifact_uri: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    metrics_json: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    active: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    created_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)


class ThreatIntelCache(Base):
    __tablename__ = "threat_intel_cache"

    cve_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    epss: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    percentile: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    model_version: Mapped[str] = mapped_column(String(64), default="v2025.03.14", nullable=False)
    cisa_kev: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    kev_due_date: Mapped[Optional[str]] = mapped_column(String(32), nullable=True)
    advisory_source: Mapped[str] = mapped_column(String(64), default="first+cisa", nullable=False)
    updated_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)


class AuditLogEntry(Base):
    __tablename__ = "audit_log"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    org_id: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    user_id: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    actor: Mapped[str] = mapped_column(String(128), nullable=False)
    event_type: Mapped[str] = mapped_column(String(64), nullable=False)
    action: Mapped[str] = mapped_column(String(64), nullable=False)
    target_type: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    target_id: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    project_id: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    finding_id: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    details_json: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    prev_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    entry_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    created_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)
