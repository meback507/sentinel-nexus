"""Normalized Pydantic v2 domain models for Sentinel Nexus."""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Any, Literal, Optional
from pydantic import BaseModel, Field


class Role(str, Enum):
    ADMIN = "admin"
    SECURITY_ENGINEER = "security_engineer"
    DEVELOPER = "developer"
    AUDITOR = "auditor"


class Severity(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"


class FindingStatus(str, Enum):
    OPEN = "open"
    CONFIRMED = "confirmed"
    FALSE_POSITIVE = "false_positive"
    ACCEPTED = "accepted"
    FIXED = "fixed"
    SUPPRESSED_BY_MODEL = "suppressed_by_model"


class LLMPolicy(str, Enum):
    EXTERNAL_OK = "external_ok"
    LOCAL_ONLY = "local_only"
    NONE = "none"


class Exposure(str, Enum):
    INTERNET = "internet"
    INTERNAL = "internal"
    OFFLINE = "offline"


class Reachability(str, Enum):
    REACHABLE = "REACHABLE"
    IMPORTED = "IMPORTED"
    DORMANT = "DORMANT"
    UNKNOWN = "UNKNOWN"


class ActionQuadrant(str, Enum):
    ACT_NOW = "ACT_NOW"
    CRITICAL_PATCH = "CRITICAL_PATCH"
    OPPORTUNISTIC = "OPPORTUNISTIC"
    ROUTINE = "ROUTINE"


class AnalysisDepth(str, Enum):
    DEEP_CPG = "deep_cpg"
    AST = "ast"
    SHALLOW = "shallow"


class VariantTier(str, Enum):
    STRUCTURAL = "structural"
    SEMANTIC = "semantic"
    EMBEDDING = "embedding"


class ScanContext(BaseModel):
    scan_id: str
    project_id: str
    workspace_path: str
    commit_sha: str = "HEAD"
    base_sha: Optional[str] = None
    changed_files: list[str] = Field(default_factory=list)
    languages: set[str] = Field(default_factory=set)
    llm_policy: LLMPolicy = LLMPolicy.LOCAL_ONLY
    exposure: Exposure = Exposure.INTERNAL
    data_sensitivity: int = Field(default=3, ge=1, le=5)
    target_url: Optional[str] = None
    custom_rules: list[dict[str, Any]] = Field(default_factory=list)
    metadata: dict[str, Any] = Field(default_factory=dict)


class SliceLine(BaseModel):
    line: int
    content: str
    role: Optional[Literal["source", "flow", "sanitizer", "sink", "context"]] = "context"


class CodeSlice(BaseModel):
    file_path: str
    start_line: int
    end_line: int
    lines: list[SliceLine] = Field(default_factory=list)
    callee_summaries: list[str] = Field(default_factory=list)
    sanitizers_on_path: list[str] = Field(default_factory=list)
    framework_hints: list[str] = Field(default_factory=list)

    def has_line(self, file_path: str, line: int) -> bool:
        norm_self = self.file_path.replace("\\", "/")
        norm_req = file_path.replace("\\", "/")
        if norm_self != norm_req and not norm_self.endswith("/" + norm_req) and not norm_req.endswith("/" + norm_self):
            return False
        return any(item.line == line for item in self.lines)

    def render_numbered(self) -> str:
        return "\n".join(f"{item.line:4d}: {item.content}" for item in self.lines)


class ProjectMemory(BaseModel):
    id: str
    project_id: str
    scope: str
    instruction: str
    created_by: str
    created_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())


class RawFinding(BaseModel):
    engine: str
    rule_id: str
    title: str
    description: str
    remediation: str = ""
    severity: Severity = Severity.MEDIUM
    cwe: Optional[str] = None
    cve: Optional[str] = None
    language: Optional[str] = None
    file_path: str
    line_start: int = 1
    line_end: int = 1
    code_snippet: str = ""
    sink_symbol: str = ""
    origin: Literal["rule", "taint", "sca", "secret", "iac", "container", "api", "llm", "variant", "threatgate", "simulation"] = "rule"
    analysis_depth: AnalysisDepth = AnalysisDepth.SHALLOW
    reachability: Reachability = Reachability.UNKNOWN
    package_name: Optional[str] = None
    installed_version: Optional[str] = None
    fixed_version: Optional[str] = None
    license: Optional[str] = None
    cvss_score: Optional[float] = None
    cvss_vector: Optional[str] = None
    standards: list[str] = Field(default_factory=list)
    details: dict[str, Any] = Field(default_factory=dict)


class Finding(BaseModel):
    id: str
    project_id: str
    scan_id: str
    engine: str
    rule_id: str
    cwe: Optional[str] = None
    cve: Optional[str] = None
    title: str
    description: str = ""
    remediation: str = ""
    severity: Severity = Severity.MEDIUM
    language: Optional[str] = None
    file_path: str
    line_start: int = 1
    line_end: int = 1
    code_snippet: str = ""
    snippet_hash: str = ""
    fingerprint: str = ""
    author_name: str = "Unknown"
    author_email: str = ""
    commit_sha: str = "HEAD"
    status: FindingStatus = FindingStatus.OPEN
    origin: str = "rule"
    analysis_depth: AnalysisDepth = AnalysisDepth.SHALLOW
    reachability: Reachability = Reachability.UNKNOWN
    package_name: Optional[str] = None
    installed_version: Optional[str] = None
    fixed_version: Optional[str] = None
    license: Optional[str] = None
    cvss_score: float = 0.0
    cvss_vector: str = ""
    epss_score: float = 0.0
    epss_percentile: float = 0.0
    epss_model_version: Optional[str] = None
    in_kev: bool = False
    composite_risk_score: float = 0.0
    quadrant: ActionQuadrant = ActionQuadrant.ROUTINE
    sla_days: int = 90
    standards: list[str] = Field(default_factory=list)
    variant_of: Optional[str] = None
    first_seen_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    last_seen_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    details: dict[str, Any] = Field(default_factory=dict)


class EvidenceRef(BaseModel):
    file_path: str
    line: int
    note: str = ""


class TriageVerdict(BaseModel):
    verdict: Literal["true_positive", "false_positive", "uncertain"]
    confidence: float = Field(ge=0.0, le=1.0)
    rationale: str = Field(max_length=800)
    evidence: list[EvidenceRef] = Field(default_factory=list)
    missing_context: list[str] = Field(default_factory=list)
    sanitizer_found: bool = False
    attacker_controlled_source: bool = False


class FeatureVector(BaseModel):
    finding_id: str
    rule_id: str
    cwe: str = ""
    engine: str = ""
    severity_num: float = 0.5
    rule_hist_precision: float = 0.75
    sink_kind: str = "unknown"
    taint_path_length: int = 1
    sanitizer_count: int = 0
    is_test_file: bool = False
    is_generated: bool = False
    is_vendored: bool = False
    reachable: bool = True
    exposure_score: float = 0.6
    auth_required: bool = True
    confirmed_variants_count: int = 0
    author_hist_fp_rate: float = 0.2
    age_days: int = 0
    extra: dict[str, float] = Field(default_factory=dict)


class FPScore(BaseModel):
    p_false_positive: float = Field(ge=0.0, le=1.0)
    model_version: str
    top_factors: list[tuple[str, float]] = Field(default_factory=list)


class VariantMatch(BaseModel):
    source_finding_id: str
    candidate_file: str
    candidate_symbol: str
    line_start: int
    line_end: int
    tier: VariantTier
    sim_structural: float = Field(ge=0.0, le=1.0)
    sim_semantic: float = Field(ge=0.0, le=1.0)
    sim_embedding: float = Field(ge=0.0, le=1.0)
    combined_score: float = Field(ge=0.0, le=1.0)
    status: Literal["high_confidence_variant", "likely_variant", "candidate", "rejected"]
    snippet: str = ""


class RiskContext(BaseModel):
    exposure: Exposure = Exposure.INTERNAL
    data_sensitivity: int = Field(default=3, ge=1, le=5)
    reachability: Reachability = Reachability.UNKNOWN
    variant_confirmed: bool = False
    variant_count: int = 0
    public_exploit: bool = False
    in_kev: bool = False
    epss: Optional[float] = None
    epss_percentile: Optional[float] = None
    epss_model_version: Optional[str] = None
    cvss: Optional[float] = None
    impact_estimate_usd: Optional[float] = None
    incident_links_count: int = 0


class RiskResult(BaseModel):
    risk_score: float = Field(ge=0.0, le=100.0)
    quadrant: ActionQuadrant
    urgency: str
    sla_days: int
    cvss: float
    epss: float
    epss_model_version: Optional[str] = None
    in_kev: bool = False
    components: dict[str, float] = Field(default_factory=dict)


class Forecast(BaseModel):
    p_30d: float = Field(ge=0.0, le=1.0)
    p_90d: float = Field(ge=0.0, le=1.0)
    p_180d: float = Field(ge=0.0, le=1.0)
    interval_90d: tuple[float, float]
    expected_loss: Optional[float] = None
    factors: list[tuple[str, float]] = Field(default_factory=list)
    model_version: str
    basis: Literal["epss_blend", "learned", "prior_only"]


class Patch(BaseModel):
    id: str
    finding_id: str
    file_path: str
    unified_diff: str
    explanation: str
    tests_to_add: list[str] = Field(default_factory=list)
    risk_notes: str = ""
    origin: Literal["llm", "deterministic_template"] = "deterministic_template"


class VerificationResult(BaseModel):
    patch_id: str
    passed: bool
    finding_eliminated: bool
    new_findings_count: int = 0
    tests_status: Literal["passed", "failed", "not_run"] = "not_run"
    details: str = ""


class LLMRequest(BaseModel):
    template_id: str
    template_version: str = "v1"
    system_prompt: str
    user_prompt: str
    output_schema: dict[str, Any] = Field(default_factory=dict)
    project_id: Optional[str] = None
    scan_id: Optional[str] = None
    llm_policy: LLMPolicy = LLMPolicy.LOCAL_ONLY
    max_tokens: int = 1024
    temperature: float = 0.1


class LLMResponse(BaseModel):
    success: bool
    provider: str
    model: str
    content_json: Optional[dict[str, Any]] = None
    raw_text: str = ""
    cached: bool = False
    redacted_count: int = 0
    tokens_in: int = 0
    tokens_out: int = 0
    cost_usd: float = 0.0
    error: Optional[str] = None


def raw_to_finding(
    raw: RawFinding,
    *,
    finding_id: str,
    project_id: str,
    scan_id: str,
    fingerprint: str,
    snippet_hash: str,
) -> Finding:
    return Finding(
        id=finding_id,
        project_id=project_id,
        scan_id=scan_id,
        engine=raw.engine,
        rule_id=raw.rule_id,
        cwe=raw.cwe,
        cve=raw.cve,
        title=raw.title,
        description=raw.description,
        remediation=raw.remediation,
        severity=raw.severity,
        language=raw.language,
        file_path=raw.file_path,
        line_start=raw.line_start,
        line_end=raw.line_end,
        code_snippet=raw.code_snippet,
        snippet_hash=snippet_hash,
        fingerprint=fingerprint,
        origin=raw.origin,
        analysis_depth=raw.analysis_depth,
        reachability=raw.reachability,
        package_name=raw.package_name,
        installed_version=raw.installed_version,
        fixed_version=raw.fixed_version,
        license=raw.license,
        cvss_score=raw.cvss_score or 0.0,
        cvss_vector=raw.cvss_vector or "",
        standards=list(raw.standards),
        details=dict(raw.details),
    )


def finding_to_legacy_dict(f: Finding) -> dict[str, Any]:
    """Maps normalized Finding back to the legacy dictionary shape expected by existing exporters/UI."""
    legacy_type = f.engine.split(".")[0] if "." in f.engine else f.engine
    return {
        "id": f.id,
        "scan_id": f.scan_id,
        "project_id": f.project_id,
        "type": legacy_type,
        "engine": f.engine,
        "rule_id": f.rule_id,
        "title": f.title,
        "description": f.description,
        "remediation": f.remediation,
        "severity": f.severity.value if isinstance(f.severity, Enum) else str(f.severity),
        "cwe_id": f.cwe,
        "cve_id": f.cve,
        "language": f.language,
        "package_name": f.package_name,
        "installed_version": f.installed_version,
        "fixed_version": f.fixed_version,
        "license": f.license,
        "file_path": f.file_path,
        "line_start": f.line_start,
        "line_end": f.line_end,
        "code_snippet": f.code_snippet,
        "cvss_score": f.cvss_score,
        "cvss_vector": f.cvss_vector,
        "epss_score": f.epss_score,
        "epss_percentile": f.epss_percentile,
        "composite_risk_score": f.composite_risk_score,
        "quadrant": f.quadrant.value if isinstance(f.quadrant, Enum) else str(f.quadrant),
        "urgency": f.details.get("urgency", "LOW"),
        "sla_days": f.sla_days,
        "standards": f.standards,
        "status": f.status.value if isinstance(f.status, Enum) else str(f.status),
        "author_name": f.author_name,
        "author_email": f.author_email,
        "commit_hash": f.commit_sha,
        "fingerprint": f.fingerprint,
        "cisa_kev": f.in_kev,
        "reachability": f.reachability.value if isinstance(f.reachability, Enum) else str(f.reachability),
        "reachability_status": f.reachability.value if isinstance(f.reachability, Enum) else str(f.reachability),
        "origin": f.origin,
        "analysis_depth": f.analysis_depth.value if isinstance(f.analysis_depth, Enum) else str(f.analysis_depth),
        **{k: v for k, v in f.details.items() if k not in {"id", "project_id", "scan_id"}},
    }
