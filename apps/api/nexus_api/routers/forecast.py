"""Breach Forecast, Incident Feedback Loop, and EPSS delta endpoints (/api/v1/forecast, /incidents)."""

from __future__ import annotations

from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel

from nexus_api.deps import assert_finding_access, get_current_actor, get_store, require_action
from nexus_api.routers.findings import _dict_to_domain_finding
from nexus_core.models import Exposure, Reachability, RiskContext
from nexus_db.rls import ActorContext, AuthorizationPolicy
from nexus_db.sqlite_store import SentinelDB
from nexus_risk.forecaster import IncidentForecaster
from nexus_risk.intel_sync import BlastRadiusSweeper, epss_service

router = APIRouter(tags=["forecast"])


class CreateIncidentRequest(BaseModel):
    project_id: str
    finding_id: Optional[str] = None
    cve: Optional[str] = None
    source: str = "siem"
    incident_ref: Optional[str] = None


@router.get("/forecast/summary")
def get_forecast_summary(
    project_id: Optional[str] = Query(default=None),
    actor: ActorContext = Depends(get_current_actor),
    store: SentinelDB = Depends(get_store),
) -> dict:
    findings = AuthorizationPolicy.filter_findings(actor, store.list_findings(project_id=project_id))
    active = [f for f in findings if str(f.get("status") or "open").lower() != "resolved"]
    incident_count = store.count_incident_links(project_id=project_id)
    forecaster = IncidentForecaster()

    ranked: list[dict] = []
    for f in active[:200]:
        dom = _dict_to_domain_finding(f)
        ctx = RiskContext(
            exposure=Exposure.INTERNET,
            reachability=Reachability.REACHABLE if f.get("type") == "sast" else Reachability.UNKNOWN,
            incident_links_count=incident_count,
            impact_estimate_usd=125_000.0,
        )
        fc = forecaster.forecast(dom, ctx)
        ranked.append(
            {
                "finding_id": f["id"],
                "project_id": f["project_id"],
                "title": f["title"],
                "severity": f["severity"],
                "breach_prob_30d": fc.p_30d,
                "breach_prob_6m": fc.p_90d,
                "breach_prob_12m": fc.p_180d,
                "ci_low": fc.interval_90d[0],
                "ci_high": fc.interval_90d[1],
                "expected_loss_usd": fc.expected_loss,
                "factors": [{"name": k, "weight": v} for k, v in fc.factors],
                "basis": fc.basis,
                "calibration_error": None,
            }
        )
    ranked.sort(key=lambda x: x["breach_prob_30d"], reverse=True)
    portfolio_p30 = 1.0
    for item in ranked[:25]:
        portfolio_p30 *= 1.0 - item["breach_prob_30d"]
    portfolio_breach_30d = round(1.0 - portfolio_p30, 4) if ranked else 0.0

    return {
        "portfolio_breach_prob_30d": portfolio_breach_30d,
        "active_findings_evaluated": len(ranked),
        "incident_links_count": incident_count,
        "epss_model_version": epss_service.active_model_version,
        "basis_in_use": "learned" if incident_count >= 100 else "epss_blend",
        "top_risks": ranked[:15],
    }


@router.get("/incidents")
def list_incidents(
    project_id: Optional[str] = Query(default=None),
    actor: ActorContext = Depends(get_current_actor),
    store: SentinelDB = Depends(get_store),
) -> list[dict]:
    items = store.list_incident_links(project_id=project_id)
    return [i for i in items if AuthorizationPolicy.can_access_project(actor, str(i["project_id"]))]


@router.post("/incidents", status_code=status.HTTP_201_CREATED)
def record_incident(
    req: CreateIncidentRequest,
    actor: ActorContext = Depends(require_action("findings:triage")),
    store: SentinelDB = Depends(get_store),
) -> dict:
    link = store.create_incident_link(
        project_id=req.project_id,
        finding_id=req.finding_id,
        cve=req.cve,
        source=req.source,
        incident_ref=req.incident_ref,
    )
    store.append_audit_log(
        event_type="incident.linked",
        user=actor.username,
        user_id=actor.user_id,
        org_id=actor.org_id,
        project_id=req.project_id,
        finding_id=req.finding_id,
        details=link,
    )
    return link


@router.get("/findings/{finding_id}/forecast")
def get_finding_forecast(
    finding_id: str,
    impact_usd: float = Query(default=0.0, ge=0.0),
    actor: ActorContext = Depends(get_current_actor),
    store: SentinelDB = Depends(get_store),
) -> dict:
    finding = assert_finding_access(actor, finding_id, store, action="findings:read")
    proj = store.get_project_by_id(str(finding["project_id"])) or {}
    crit = float(proj.get("criticality") or 1.0)
    impact = impact_usd if impact_usd > 0 else round(crit * 125_000.0, 2)
    dom = _dict_to_domain_finding(finding)
    incident_count = store.count_incident_links(project_id=dom.project_id)
    ctx = RiskContext(
        exposure=Exposure(str(proj.get("exposure") or "internal").lower()) if proj.get("exposure") in {"internet", "internal", "offline"} else Exposure.INTERNAL,
        reachability=dom.reachability,
        incident_links_count=incident_count,
        impact_estimate_usd=impact,
        asset_criticality=crit,
    )
    fc = IncidentForecaster().forecast(dom, ctx)
    return {
        "finding_id": finding_id,
        "project_id": dom.project_id,
        "breach_prob_30d": fc.p_30d,
        "breach_prob_6m": fc.p_90d,
        "breach_prob_12m": fc.p_180d,
        "interval_90d": fc.interval_90d,
        "expected_loss_usd": fc.expected_loss,
        "factors": [{"name": k, "weight": v} for k, v in fc.factors],
        "basis": fc.basis,
        "model_version": fc.model_version,
    }


@router.get("/review-queue")
def get_human_review_queue(
    project_id: Optional[str] = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    actor: ActorContext = Depends(get_current_actor),
    store: SentinelDB = Depends(get_store),
) -> dict:
    """Active human review queue prioritizing uncertain AI triage items, Critical open items, and model-suppressed audit items."""
    visible = AuthorizationPolicy.filter_findings(actor, store.list_findings(project_id=project_id))
    queue: list[dict] = []
    for f in visible:
        st = str(f.get("status") or "open").lower()
        sev = str(f.get("severity") or "MEDIUM").upper()
        conf = f.get("ai_confidence_score")
        reason = None
        priority = 0.0
        if st == "suppressed_by_model":
            reason = "model_suppression_audit"
            priority = 0.85
        elif st == "open" and conf is not None and 0.35 <= float(conf) <= 0.70:
            reason = "active_learning_uncertainty"
            priority = 0.90
        elif st == "open" and sev in {"CRITICAL", "HIGH"}:
            reason = "high_risk_unreviewed"
            priority = 0.95 if sev == "CRITICAL" else 0.75
        if reason:
            queue.append({**f, "review_reason": reason, "review_priority": priority})
    queue.sort(key=lambda item: item["review_priority"], reverse=True)
    return {"total": len(queue), "items": queue[:limit]}


class BlastSweepRequest(BaseModel):
    cve_id: Optional[str] = None
    package_name: Optional[str] = None
    token_query: Optional[str] = None


@router.get("/intel/blast-radius")
def get_org_blast_radius(
    cve_id: Optional[str] = Query(default=None),
    package_name: Optional[str] = Query(default=None),
    token_query: Optional[str] = Query(default=None),
    actor: ActorContext = Depends(get_current_actor),
    store: SentinelDB = Depends(get_store),
) -> dict:
    report = BlastRadiusSweeper.sweep_org(
        store, cve_id=cve_id, package_name=package_name, token_query=token_query
    )
    report["impacted_services"] = [
        svc for svc in report["impacted_services"]
        if AuthorizationPolicy.can_access_project(actor, str(svc["project_id"]))
    ]
    report["impacted_projects_count"] = len(report["impacted_services"])
    return report


@router.post("/intel/blast-radius/sweep")
def trigger_org_blast_sweep(
    req: BlastSweepRequest,
    actor: ActorContext = Depends(require_action("scans:trigger")),
    store: SentinelDB = Depends(get_store),
) -> dict:
    return get_org_blast_radius(
        cve_id=req.cve_id,
        package_name=req.package_name,
        token_query=req.token_query,
        actor=actor,
        store=store,
    )


@router.get("/scorecard")
def get_developer_security_scorecard(
    project_id: Optional[str] = Query(default=None),
    actor: ActorContext = Depends(get_current_actor),
    store: SentinelDB = Depends(get_store),
) -> dict:
    """Compute engineering security scorecard: MTTR, auto-fixed rate, SLA adherence & CWE micro-lessons."""
    import datetime as _dt

    findings = AuthorizationPolicy.filter_findings(actor, store.list_findings(project_id=project_id))
    total = len(findings)
    mitigated = [f for f in findings if str(f.get("status") or "").lower() in {"mitigated", "fixed", "resolved"}]
    auto_fixed = [f for f in mitigated if str(f.get("status") or "").lower() == "mitigated"]
    open_items = [f for f in findings if str(f.get("status") or "open").lower() in {"open", "confirmed", "in_progress"}]

    mttr_samples: list[float] = []
    for f in mitigated:
        fs = str(f.get("first_seen") or "")
        ls = str(f.get("last_seen") or "")
        try:
            d1 = _dt.datetime.fromisoformat(fs.replace("Z", "+00:00"))
            d2 = _dt.datetime.fromisoformat(ls.replace("Z", "+00:00"))
            mttr_samples.append(max(0.5, (d2 - d1).total_seconds() / 3600.0))
        except Exception:
            continue
    avg_mttr_hours = round(sum(mttr_samples) / len(mttr_samples), 1) if mttr_samples else 0.0

    now = _dt.datetime.now(_dt.timezone.utc)
    overdue = 0
    for f in open_items:
        sla = int(f.get("sla_days") or 30)
        try:
            seen = _dt.datetime.fromisoformat(str(f.get("first_seen") or "").replace("Z", "+00:00"))
            if seen.tzinfo is None:
                seen = seen.replace(tzinfo=_dt.timezone.utc)
            if (now - seen).total_seconds() / 86400.0 > sla:
                overdue += 1
        except Exception:
            pass
    sla_compliance = round(((len(open_items) - overdue) / max(1, len(open_items))) * 100.0, 1) if open_items else 100.0
    prevented_crit_high = sum(1 for f in mitigated if str(f.get("severity") or "").upper() in {"CRITICAL", "HIGH"})
    auto_fix_rate = round((len(auto_fixed) / max(1, total)) * 100.0, 1) if total else 0.0

    cwe_counts: dict[str, int] = {}
    for f in open_items:
        c = str(f.get("cwe_id") or "CWE-20")
        cwe_counts[c] = cwe_counts.get(c, 0) + 1

    lesson_catalog = {
        "CWE-89": ("Parameterized SQL Binding", "Pass query placeholders (? / %s) with tuple arguments instead of f-strings or concatenation."),
        "CWE-78": ("Safe Subprocess Invocation", "Pass explicit argv lists with shell=False and reject shell metacharacters."),
        "CWE-798": ("Zero-Trust Secret Injection", "Move credentials out of source into Vault or short-lived OIDC/IAM tokens."),
        "CWE-502": ("Safe Deserialization", "Replace pickle/yaml.load with json.loads or yaml.safe_load."),
        "CWE-639": ("Object-Level Authorization", "Verify ownership against current authenticated caller before returning records."),
    }
    coaching = []
    for cwe, cnt in sorted(cwe_counts.items(), key=lambda x: x[1], reverse=True)[:4]:
        title, tip = lesson_catalog.get(cwe, ("Secure Input Validation", "Validate untrusted boundary data with strict schema typing."))
        coaching.append({"cwe": cwe, "open_count": cnt, "lesson_title": title, "guidance": tip})

    score = max(0.0, min(100.0, round(100.0 - (len(open_items) * 4.5) - (overdue * 8.0) + (prevented_crit_high * 3.0), 1)))
    grade = "A+" if score >= 95 else "A" if score >= 85 else "B" if score >= 72 else "C" if score >= 55 else "D"

    return {
        "project_id": project_id or "portfolio",
        "grade": grade,
        "security_score": score,
        "total_findings": total,
        "mitigated_count": len(mitigated),
        "auto_fixed_count": len(auto_fixed),
        "auto_fix_velocity_pct": auto_fix_rate,
        "prevented_critical_high": prevented_crit_high,
        "mttr_hours": avg_mttr_hours,
        "sla_compliance_pct": sla_compliance,
        "overdue_open_count": overdue,
        "coaching_lessons": coaching,
    }
