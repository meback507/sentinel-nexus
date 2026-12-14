"""Isolated Plugin Endpoints: ThreatGate, Compliance, SBOM Drift, Runtime (DAST/RASP/Playground/AttackPath), Copilot, Audit."""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, Query
from pydantic import BaseModel

from nexus_api.deps import get_current_actor, get_store, require_action
from nexus_core.models import LLMPolicy
from nexus_db.rls import ActorContext, AuthorizationPolicy
from nexus_db.sqlite_store import SentinelDB
from nexus_detectors.runtime_plugins import (
    AppSecPlaygroundEngine,
    AttackPathEngine,
    DASTEngine,
    rasp_engine,
)
from nexus_detectors.threatgate import ThreatEngine, compute_delta, generate_keypair, sign_payload, verify_payload
from nexus_llm.copilot import SecurityCopilotEngine
from nexus_llm.gateway import llm_gateway
from nexus_reports.compliance import ComplianceFrameworkEngine
from nexus_reports.sbom import SBOMDriftEngine, sbom_generator

router = APIRouter(tags=["plugins"])


class ThreatGateScanRequest(BaseModel):
    file_path: str
    code: str


class ThreatGateVerifyRequest(BaseModel):
    code: str
    report_markdown: str
    signature_hex: str
    public_key_pem: str


class CopilotChatRequest(BaseModel):
    query: str
    project_id: Optional[str] = None
    llm_policy: str = "redacted"


class DASTProbeRequest(BaseModel):
    target_url: str


class PlaygroundEvalRequest(BaseModel):
    code: str
    language: str = "python"


class SBOMDriftRequest(BaseModel):
    baseline_packages: List[Dict[str, Any]]
    current_packages: List[Dict[str, Any]]


class RuntimeTelemetryRequest(BaseModel):
    project_id: str
    invoked_endpoints: List[str] = []
    loaded_packages: List[str] = []
    source: str = "opentelemetry"


class OCIImageScanRequest(BaseModel):
    image_ref: str
    trivy_json: Optional[Dict[str, Any]] = None


@router.post("/threatgate/scan")
def run_threatgate_scan(
    req: ThreatGateScanRequest,
    actor: ActorContext = Depends(get_current_actor),
) -> dict:
    engine = ThreatEngine()
    report = engine.evaluate_code(req.file_path, req.code)
    md = engine.format_threat_model_markdown(req.file_path, report, req.code)
    return {"report": report.model_dump(), "markdown": md}


@router.post("/threatgate/keys")
def create_threatgate_keypair(actor: ActorContext = Depends(require_action("projects:write"))) -> dict:
    priv, pub = generate_keypair()
    return {"private_key_pem": priv.decode("utf-8"), "public_key_pem": pub.decode("utf-8")}


@router.post("/threatgate/verify")
def verify_threatgate_seal(
    req: ThreatGateVerifyRequest,
    actor: ActorContext = Depends(get_current_actor),
) -> dict:
    valid = verify_payload(req.code, req.report_markdown, req.signature_hex, req.public_key_pem.encode("utf-8"))
    return {"verified": valid}


@router.get("/compliance")
def get_compliance_dashboard(
    project_id: Optional[str] = Query(default=None),
    actor: ActorContext = Depends(get_current_actor),
    store: SentinelDB = Depends(get_store),
) -> dict:
    findings = AuthorizationPolicy.filter_findings(actor, store.list_findings(project_id=project_id))
    return ComplianceFrameworkEngine.evaluate_compliance(findings)


@router.get("/sbom")
def generate_project_sbom(
    project_id: Optional[str] = Query(default=None),
    format: str = Query(default="cyclonedx"),
    actor: ActorContext = Depends(get_current_actor),
    store: SentinelDB = Depends(get_store),
) -> dict:
    findings = AuthorizationPolicy.filter_findings(actor, store.list_findings(project_id=project_id))
    sca_findings = [f for f in findings if str(f.get("type") or "").lower() == "sca" or f.get("package_name")]
    components = [
        {
            "name": f.get("package_name"),
            "version": f.get("installed_version") or "unknown",
            "ecosystem": f.get("language") or "pypi",
            "license": f.get("license") or "MIT",
            "direct": True,
        }
        for f in sca_findings
        if f.get("package_name")
    ] or None
    pname = project_id or "nexus-portfolio"
    fmt = (format or "cyclonedx").strip().lower()
    if fmt == "spdx":
        return sbom_generator.generate_spdx(project_name=pname, components=components, findings=sca_findings)
    if fmt == "openvex":
        return sbom_generator.generate_openvex(project_name=pname, findings=sca_findings)
    return sbom_generator.generate_cyclonedx(project_name=pname, components=components, findings=sca_findings)


@router.post("/sbom/drift")
def compute_sbom_drift(
    req: SBOMDriftRequest,
    actor: ActorContext = Depends(get_current_actor),
) -> dict:
    return SBOMDriftEngine().calculate_drift(req.baseline_packages, req.current_packages)


@router.post("/runtime/dast")
def run_dast_probe(
    req: DASTProbeRequest,
    actor: ActorContext = Depends(require_action("scans:trigger")),
) -> dict:
    return DASTEngine().scan_target(req.target_url)


@router.get("/runtime/rasp")
def get_rasp_telemetry(actor: ActorContext = Depends(get_current_actor)) -> dict:
    return rasp_engine.get_telemetry()


@router.post("/runtime/telemetry")
def ingest_runtime_telemetry(
    req: RuntimeTelemetryRequest,
    actor: ActorContext = Depends(require_action("scans:trigger")),
    store: SentinelDB = Depends(get_store),
) -> dict:
    """Ingest production OTel/eBPF telemetry and recalibrate open findings' reachability & risk scores."""
    from nexus_api.deps import assert_project_access
    from nexus_api.routers.findings import _dict_to_domain_finding
    from nexus_core.models import Exposure, Reachability, RiskContext
    from nexus_risk.scorer import NexusRiskScorer

    proj = assert_project_access(actor, req.project_id, store)
    summary = rasp_engine.ingest_otel_ebpf_telemetry(
        project_id=req.project_id,
        invoked_endpoints=req.invoked_endpoints,
        loaded_packages=req.loaded_packages,
        source=req.source,
    )
    scorer = NexusRiskScorer()
    exp = Exposure(str(proj.get("exposure") or "internal").lower()) if proj.get("exposure") in {"internet", "internal", "offline"} else Exposure.INTERNAL
    recalibrated = 0
    for f in store.list_findings(project_id=req.project_id):
        rt = rasp_engine.resolve_runtime_reachability(
            project_id=req.project_id,
            package_name=f.get("package_name"),
            file_path=f.get("file_path"),
            code_snippet=f.get("code_snippet"),
        )
        if rt in {"REACHABLE", "DORMANT"}:
            dom = _dict_to_domain_finding(f)
            dom.reachability = Reachability(rt)
            rres = scorer.score(dom, RiskContext(exposure=exp, reachability=dom.reachability))
            store.update_finding_reachability(f["id"], rt, rres.risk_score, rres.quadrant.value)
            recalibrated += 1
    return {**summary, "recalibrated_findings": recalibrated}


@router.get("/runtime/attack-path")
def get_attack_paths(
    project_id: Optional[str] = Query(default=None),
    actor: ActorContext = Depends(get_current_actor),
    store: SentinelDB = Depends(get_store),
) -> dict:
    import os
    findings = AuthorizationPolicy.filter_findings(actor, store.list_findings(project_id=project_id))
    ws = None
    if project_id:
        proj = store.get_project_by_id(project_id) or {}
        cand = str(proj.get("git_url") or "")
        if cand and os.path.isdir(cand):
            ws = cand
    return AttackPathEngine.build_graph(findings, workspace_path=ws, project_id=project_id)


@router.post("/runtime/playground")
def eval_playground(
    req: PlaygroundEvalRequest,
    actor: ActorContext = Depends(get_current_actor),
) -> dict:
    return AppSecPlaygroundEngine.evaluate_snippet(req.code, language=req.language)


@router.post("/copilot/chat")
def copilot_chat(
    req: CopilotChatRequest,
    actor: ActorContext = Depends(get_current_actor),
    store: SentinelDB = Depends(get_store),
) -> dict:
    findings = AuthorizationPolicy.filter_findings(actor, store.list_findings(project_id=req.project_id))
    proj = store.get_project_by_id(req.project_id) if req.project_id else None
    scans = store.list_scans(project_id=req.project_id)
    latest_scan = scans[0] if scans else None
    saved_llm = store.get_integration("llm_config") or {}
    proj_pol = str((proj or {}).get("llm_policy") or saved_llm.get("default_policy") or "").strip().lower()
    raw_pol = req.llm_policy if req.llm_policy != "redacted" else (proj_pol or "local_only")
    try:
        policy = LLMPolicy(raw_pol)
    except ValueError:
        policy = LLMPolicy.EXTERNAL_OK if saved_llm.get("default_policy") == "external_ok" else LLMPolicy.LOCAL_ONLY

    return SecurityCopilotEngine.chat(
        message=req.query,
        project_id=req.project_id,
        project_name=str((proj or {}).get("name") or "Portfolio"),
        project_risk_score=float((latest_scan or {}).get("composite_risk_score") or 0.0),
        findings=findings,
        llm_policy=policy,
        gateway=llm_gateway,
    )


@router.get("/audit")
def list_audit_logs(
    limit: int = Query(default=200, ge=1, le=1000),
    actor: ActorContext = Depends(require_action("audit:read")),
    store: SentinelDB = Depends(get_store),
) -> list[dict]:
    return store.list_audit_logs(org_id=actor.org_id, limit=limit)


@router.get("/audit/verify")
def verify_audit_chain(
    actor: ActorContext = Depends(require_action("audit:read")),
    store: SentinelDB = Depends(get_store),
) -> dict:
    valid, count = store.verify_audit_chain(org_id=actor.org_id)
    return {"valid": valid, "entries_verified": count, "org_id": actor.org_id}


@router.post("/sca/oci/scan")
def scan_oci_container_image(
    req: OCIImageScanRequest,
    actor: ActorContext = Depends(require_action("scans:trigger")),
) -> dict:
    from nexus_detectors.sca import OCIImageScanner

    if req.trivy_json is not None:
        parsed = OCIImageScanner.parse_trivy_or_grype_json(req.trivy_json, source_file=req.image_ref)
        return {"image": req.image_ref, "engine": "oci-report-ingest", "findings_count": len(parsed), "findings": parsed}
    res = OCIImageScanner.scan_image_ref(req.image_ref)
    return {**res, "findings_count": len(res.get("findings", []))}
