"""Isolated Plugin Endpoints: ThreatGate, Compliance, SBOM Drift, Runtime (DAST/RASP/Playground/AttackPath), Copilot, Audit."""

from __future__ import annotations

import json
import os
import urllib.parse
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, Header, HTTPException, Query, Request
from fastapi.responses import StreamingResponse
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
from nexus_integrations.ci_gate import policy_studio
from nexus_llm.copilot import SecurityCopilotEngine
from nexus_llm.gateway import llm_gateway
from nexus_reports.compliance import ComplianceFrameworkEngine, SLADigestReporter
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
    openapi_spec: Optional[Any] = None


class CSPMIngestRequest(BaseModel):
    project_id: Optional[str] = None
    snapshot: Dict[str, Any]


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
    return DASTEngine.scan_target(req.target_url, openapi_spec=req.openapi_spec)


@router.post("/runtime/cspm")
def ingest_cspm_snapshot(
    req: CSPMIngestRequest,
    actor: ActorContext = Depends(require_action("scans:trigger")),
) -> dict:
    return AttackPathEngine.ingest_cloud_posture(req.snapshot, project_id=req.project_id)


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


@router.post("/copilot/chat/stream")
def copilot_chat_stream(
    req: CopilotChatRequest,
    actor: ActorContext = Depends(get_current_actor),
    store: SentinelDB = Depends(get_store),
) -> StreamingResponse:
    """Server-Sent Events (SSE) token stream for Security Copilot & remediation Q&A."""
    from nexus_core.models import LLMRequest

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

    def _event_gen():
        if llm_gateway.provider != "none" and policy != LLMPolicy.NONE:
            sev_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
            top = sorted(findings, key=lambda x: sev_order.get(str(x.get("severity") or "MEDIUM").upper(), 5))[:6]
            ctx = "\n".join(
                f"- [{f.get('severity', 'HIGH')}] {f.get('title', '')} ({f.get('cwe_id') or 'CWE'}) at {f.get('file_path', '?')}:{f.get('line_start', 1)}"
                for f in top
            )
            chunks_out: list[str] = []
            resp = llm_gateway.complete_stream(
                LLMRequest(
                    template_id="copilot.stream",
                    system_prompt="You are Sentinel Nexus AppSec Copilot. Give concise, actionable code remediation advice.",
                    user_prompt=f"Project={(proj or {}).get('name') or 'Portfolio'}\nFindings:\n{ctx}\n\nQuestion: {req.query}",
                    project_id=req.project_id,
                    llm_policy=policy,
                    max_tokens=900,
                ),
                on_token=chunks_out.append,
            )
            if resp.success and chunks_out:
                for ch in chunks_out:
                    yield f"data: {json.dumps({'delta': ch, 'provider': resp.provider, 'model': resp.model})}\n\n"
                yield f"data: {json.dumps({'done': True, 'provider': resp.provider, 'model': resp.model})}\n\n"
                return

        res = SecurityCopilotEngine.chat(
            message=req.query,
            project_id=req.project_id,
            project_name=str((proj or {}).get("name") or "Portfolio"),
            project_risk_score=float((latest_scan or {}).get("composite_risk_score") or 0.0),
            findings=findings,
            llm_policy=LLMPolicy.NONE,
            gateway=None,
        )
        words = str(res.get("reply") or "").split(" ")
        for idx, w in enumerate(words):
            sep = "" if idx == 0 else " "
            yield f"data: {json.dumps({'delta': sep + w, 'provider': 'builtin-copilot', 'model': 'deterministic'})}\n\n"
        yield f"data: {json.dumps({'done': True, 'provider': 'builtin-copilot', 'model': 'deterministic'})}\n\n"

    return StreamingResponse(_event_gen(), media_type="text/event-stream")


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


class PolicyUpdateRequest(BaseModel):
    project_id: Optional[str] = None
    yaml_text: Optional[str] = None
    policy: Optional[Dict[str, Any]] = None


class PolicyEvaluateRequest(BaseModel):
    project_id: Optional[str] = None
    findings: Optional[List[Dict[str, Any]]] = None
    repo_path: Optional[str] = None


class WaiverCreateRequest(BaseModel):
    project_id: Optional[str] = None
    finding_id: Optional[str] = None
    rule_id: Optional[str] = None
    reason: str
    expires_days: int = 14
    expires_at: Optional[str] = None


@router.get("/policy")
def get_policy_as_code(
    project_id: Optional[str] = Query(default=None),
    actor: ActorContext = Depends(get_current_actor),
    store: SentinelDB = Depends(get_store),
) -> dict:
    return {
        "project_id": project_id,
        "policy": policy_studio.get_policy(project_id, store=store),
        "yaml": policy_studio.get_policy_yaml(project_id, store=store),
    }


@router.put("/policy")
def update_policy_as_code(
    req: PolicyUpdateRequest,
    actor: ActorContext = Depends(require_action("findings:override_safety")),
    store: SentinelDB = Depends(get_store),
) -> dict:
    payload = req.yaml_text if req.yaml_text is not None else (req.policy or {})
    try:
        saved = policy_studio.set_policy(payload, project_id=req.project_id, store=store)
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"Invalid Policy-as-Code YAML: {exc}")
    store.append_audit_log(
        event_type="policy.updated",
        user=actor.username,
        user_id=actor.user_id,
        org_id=actor.org_id,
        project_id=req.project_id,
        details={"project_id": req.project_id or "global"},
    )
    return {"saved": True, "project_id": req.project_id, "policy": saved, "yaml": saved.get("yaml")}


@router.post("/policy/evaluate")
def evaluate_policy_as_code(
    req: PolicyEvaluateRequest,
    actor: ActorContext = Depends(get_current_actor),
    store: SentinelDB = Depends(get_store),
) -> dict:
    findings = req.findings if req.findings is not None else AuthorizationPolicy.filter_findings(
        actor, store.list_findings(project_id=req.project_id)
    )
    return policy_studio.evaluate_with_waivers(
        findings,
        project_id=req.project_id,
        store=store,
        repo_path=req.repo_path,
    )


@router.get("/waivers")
def list_policy_waivers(
    project_id: Optional[str] = Query(default=None),
    active_only: bool = Query(default=False),
    actor: ActorContext = Depends(get_current_actor),
    store: SentinelDB = Depends(get_store),
) -> dict:
    items = store.list_waivers(org_id=actor.org_id, project_id=project_id, active_only=active_only)
    return {"count": len(items), "items": items}


@router.post("/waivers", status_code=201)
def create_policy_waiver(
    req: WaiverCreateRequest,
    actor: ActorContext = Depends(require_action("findings:override_safety")),
    store: SentinelDB = Depends(get_store),
) -> dict:
    if not req.finding_id and not req.rule_id:
        raise HTTPException(status_code=400, detail="Either finding_id or rule_id is required for a waiver")
    waiver = store.create_waiver(
        org_id=actor.org_id,
        project_id=req.project_id,
        finding_id=req.finding_id,
        rule_id=req.rule_id,
        reason=req.reason,
        approved_by=actor.username,
        created_by=actor.username,
        expires_days=req.expires_days,
        expires_at=req.expires_at,
    )
    store.append_audit_log(
        event_type="policy.waiver_created",
        user=actor.username,
        user_id=actor.user_id,
        org_id=actor.org_id,
        project_id=req.project_id,
        finding_id=req.finding_id,
        details={"waiver_id": waiver["id"], "rule_id": req.rule_id, "expires_at": waiver["expires_at"]},
    )
    return waiver


@router.delete("/waivers/{waiver_id}")
def revoke_policy_waiver(
    waiver_id: str,
    actor: ActorContext = Depends(require_action("findings:override_safety")),
    store: SentinelDB = Depends(get_store),
) -> dict:
    ok = store.revoke_waiver(waiver_id, org_id=actor.org_id)
    if not ok:
        raise HTTPException(status_code=404, detail="Waiver not found or already revoked")
    store.append_audit_log(
        event_type="policy.waiver_revoked",
        user=actor.username,
        user_id=actor.user_id,
        org_id=actor.org_id,
        details={"waiver_id": waiver_id},
    )
    return {"revoked": True, "waiver_id": waiver_id}


@router.get("/reports/sla-digest")
def get_sla_digest(
    project_id: Optional[str] = Query(default=None),
    actor: ActorContext = Depends(get_current_actor),
    store: SentinelDB = Depends(get_store),
) -> dict:
    return SLADigestReporter.generate_digest(store, project_id=project_id)


@router.post("/reports/sla-digest/dispatch")
def dispatch_sla_digest(
    project_id: Optional[str] = Query(default=None),
    actor: ActorContext = Depends(require_action("models:admin")),
    store: SentinelDB = Depends(get_store),
) -> dict:
    from nexus_worker.scheduler import scan_scheduler

    return scan_scheduler.dispatch_sla_digest(store=store, project_id=project_id)


def _authenticate_machine_or_actor(
    *,
    authorization: str,
    x_api_key: str,
    machine_header: str,
    env_secret_name: str,
    store: SentinelDB,
    default_actor_name: str = "cluster-agent",
) -> tuple[str, str]:
    import hmac as _hmac

    secret = os.getenv(env_secret_name, "").strip()
    if secret and machine_header and _hmac.compare_digest(machine_header.strip(), secret):
        return default_actor_name, "org_default"
    if authorization.startswith("Bearer ") or x_api_key.startswith("nxp_"):
        tok = x_api_key.strip() if x_api_key.startswith("nxp_") else authorization.split(" ", 1)[1].strip()
        if tok.startswith("nxp_"):
            rec = store.authenticate_api_token(tok)
            if rec:
                return rec["username"], rec["org_id"]
        else:
            from nexus_api.security import decode_and_verify_token

            try:
                claims = decode_and_verify_token(tok)
                return str(claims.get("username") or claims.get("sub") or "api-user"), str(claims.get("org_id") or "org_default")
            except Exception:
                pass
    raise HTTPException(status_code=401, detail="Valid authentication token or machine header required")


@router.post("/runtime/k8s/admission")
async def k8s_validating_admission(
    request: Request,
    authorization: str = Header(default=""),
    x_api_key: str = Header(default="", alias="X-API-Key"),
    x_nexus_admission_token: str = Header(default=""),
    store: SentinelDB = Depends(get_store),
) -> dict:
    """Kubernetes ValidatingAdmissionWebhook endpoint verifying container images, Policy-as-Code, ThreatGate & Cosign signatures."""
    from nexus_detectors.sca import OCIImageScanner
    from nexus_reports.sbom import CosignSLSAEngine

    actor_name, org_id = _authenticate_machine_or_actor(
        authorization=authorization,
        x_api_key=x_api_key,
        machine_header=x_nexus_admission_token,
        env_secret_name="K8S_ADMISSION_TOKEN",
        store=store,
        default_actor_name="k8s-apiserver",
    )

    body = await request.json()
    req_obj = body.get("request") if isinstance(body, dict) and isinstance(body.get("request"), dict) else body
    uid = str((req_obj or {}).get("uid") or "admission-req-1")
    k8s_obj = (req_obj or {}).get("object") or {}
    meta = k8s_obj.get("metadata") or {}
    annotations = meta.get("annotations") or {}
    spec = k8s_obj.get("spec") or {}
    containers = spec.get("containers") or (spec.get("template", {}).get("spec", {}).get("containers") or [])
    if not containers and isinstance(body, dict) and body.get("image"):
        containers = [{"name": "container", "image": body.get("image")}]

    pol = policy_studio.get_policy(meta.get("labels", {}).get("nexus.sentinel/project-id"), store=store)
    all_findings: List[Dict[str, Any]] = []
    scanned_images: List[str] = []
    denial_reasons: List[str] = []

    for c in containers:
        img = str(c.get("image") or "").strip()
        if not img:
            continue
        scanned_images.append(img)
        oci_res = OCIImageScanner.scan_image_ref(img)
        all_findings.extend(oci_res.get("findings") or [])

    project_id = meta.get("labels", {}).get("nexus.sentinel/project-id")
    if project_id:
        all_findings.extend(store.list_findings(project_id=project_id))

    gate = policy_studio.evaluate_with_waivers(all_findings, project_id=project_id, store=store)
    if not gate["passed"]:
        denial_reasons.extend(gate["reasons"])

    if pol.get("require_threatgate_seal"):
        seal_val = annotations.get("nexus.sentinel/threatgate-seal")
        if not seal_val:
            denial_reasons.append("Pod lacks required 'nexus.sentinel/threatgate-seal' attestation annotation")

    if pol.get("require_cosign_signature"):
        cosign_sig = annotations.get("nexus.sentinel/cosign-signature")
        cosign_pub = annotations.get("nexus.sentinel/cosign-pubkey")
        for img in scanned_images:
            cver = CosignSLSAEngine.verify_cosign_signature(
                img,
                signature_b64=cosign_sig,
                public_key_pem=cosign_pub,
                certificate_identity=annotations.get("nexus.sentinel/cosign-identity"),
                certificate_oidc_issuer=annotations.get("nexus.sentinel/cosign-issuer"),
            )
            if not cver["verified"]:
                denial_reasons.append(f"Cosign signature verification failed for `{img}`: {cver.get('reason')}")

    allowed = len(denial_reasons) == 0
    store.append_audit_log(
        event_type="k8s.admission_evaluated",
        user=actor_name,
        org_id=org_id,
        project_id=project_id,
        details={"uid": uid, "images": scanned_images, "allowed": allowed, "reasons": denial_reasons},
    )
    return {
        "apiVersion": "admission.k8s.io/v1",
        "kind": "AdmissionReview",
        "response": {
            "uid": uid,
            "allowed": allowed,
            "status": {
                "code": 200 if allowed else 403,
                "message": "Allowed by Sentinel Nexus Policy-as-Code, ThreatGate & Cosign"
                if allowed
                else "Denied by Sentinel Nexus Admission Policy: " + "; ".join(denial_reasons),
            },
        },
        "evaluation": {"images": scanned_images, "gate": gate, "reasons": denial_reasons},
    }


class HARReplayRequest(BaseModel):
    har_data: Dict[str, Any]
    auth_headers: Optional[Dict[str, str]] = None
    test_secondary_headers: Optional[Dict[str, str]] = None
    execute_live: bool = False


class DOMProbeRequest(BaseModel):
    target_url: str = ""
    inline_html: Optional[str] = None


class CosignVerifyRequest(BaseModel):
    image_ref: str
    signature_b64: Optional[str] = None
    public_key_pem: Optional[str] = None
    payload_text: Optional[str] = None
    certificate_identity: Optional[str] = None
    certificate_oidc_issuer: Optional[str] = None


class SLSAVexAttestRequest(BaseModel):
    project_id: Optional[str] = None
    project_name: str = "Sentinel-Nexus"
    commit_sha: str = "HEAD"


@router.post("/runtime/dast/har-replay")
def replay_har_dast(
    req: HARReplayRequest,
    actor: ActorContext = Depends(require_action("scans:trigger")),
) -> dict:
    return DASTEngine.replay_har_authenticated(
        req.har_data,
        auth_headers=req.auth_headers,
        test_secondary_headers=req.test_secondary_headers,
        execute_live=req.execute_live,
    )


@router.post("/runtime/dast/dom-probe")
def probe_browser_dom_dast(
    req: DOMProbeRequest,
    actor: ActorContext = Depends(require_action("scans:trigger")),
) -> dict:
    return DASTEngine.run_browser_dom_probe(req.target_url, inline_html=req.inline_html)


@router.post("/supply-chain/cosign/verify")
def verify_cosign_image(
    req: CosignVerifyRequest,
    actor: ActorContext = Depends(require_action("scans:read")),
) -> dict:
    from nexus_reports.sbom import CosignSLSAEngine

    return CosignSLSAEngine.verify_cosign_signature(
        req.image_ref,
        signature_b64=req.signature_b64,
        public_key_pem=req.public_key_pem,
        payload_text=req.payload_text,
        certificate_identity=req.certificate_identity,
        certificate_oidc_issuer=req.certificate_oidc_issuer,
    )


@router.post("/supply-chain/slsa-vex/attest")
def generate_signed_slsa_vex_attestation(
    req: SLSAVexAttestRequest,
    actor: ActorContext = Depends(get_current_actor),
    store: SentinelDB = Depends(get_store),
) -> dict:
    from nexus_reports.sbom import CosignSLSAEngine

    proj = store.get_project_by_id(req.project_id) if req.project_id else None
    pname = str((proj or {}).get("name") or req.project_name)
    findings = AuthorizationPolicy.filter_findings(actor, store.list_findings(project_id=req.project_id))
    return CosignSLSAEngine.generate_signed_slsa_vex_bundle(
        project_name=pname,
        commit_sha=req.commit_sha,
        findings=findings,
    )


@router.post("/runtime/ebpf/falco")
async def ingest_falco_ebpf_telemetry(
    request: Request,
    authorization: str = Header(default=""),
    x_api_key: str = Header(default="", alias="X-API-Key"),
    x_nexus_telemetry_token: str = Header(default=""),
    store: SentinelDB = Depends(get_store),
) -> dict:
    """Ingest live Kubernetes Falco / Tetragon eBPF telemetry JSON and recalibrate reachability/risk."""
    from nexus_api.routers.findings import _dict_to_domain_finding
    from nexus_core.models import Exposure, Reachability, RiskContext
    from nexus_risk.scorer import NexusRiskScorer

    actor_name, _org_id = _authenticate_machine_or_actor(
        authorization=authorization,
        x_api_key=x_api_key,
        machine_header=x_nexus_telemetry_token,
        env_secret_name="TELEMETRY_INGEST_TOKEN",
        store=store,
        default_actor_name="falco-daemonset",
    )

    body = await request.json()
    if isinstance(body, list):
        events = body
        default_pid = None
    elif isinstance(body, dict):
        events = body.get("events") if isinstance(body.get("events"), list) else [body]
        default_pid = body.get("project_id")
    else:
        raise HTTPException(status_code=400, detail="Expected JSON object or list of Falco eBPF events")

    ingest_res = rasp_engine.ingest_falco_ebpf_events(events, default_project_id=default_pid)
    scorer = NexusRiskScorer()
    recalibrated = 0
    for proj_stat in ingest_res.get("projects_updated", []):
        pid = proj_stat.get("project_id")
        if not pid or pid == "default":
            continue
        proj = store.get_project_by_id(pid) or {}
        exp_val = str(proj.get("exposure") or "internal").lower()
        exp = Exposure(exp_val) if exp_val in {"internet", "internal", "offline"} else Exposure.INTERNAL
        for f in store.list_findings(project_id=pid):
            rt = rasp_engine.resolve_runtime_reachability(
                project_id=pid,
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

    store.append_audit_log(
        event_type="runtime.ebpf_falco_ingested",
        user=actor_name,
        details={"events": len(events), "runtime_alerts": ingest_res["runtime_alerts"], "recalibrated": recalibrated},
    )
    return {**ingest_res, "recalibrated_findings": recalibrated}
