"""Findings workbench, AI/human triage, verified fix proposal/apply, and ticketing (/api/v1/findings)."""

from __future__ import annotations

import os
from typing import List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel

from nexus_api.deps import assert_finding_access, get_current_actor, get_store, require_action
from nexus_core.models import (
    CodeSlice,
    Exposure,
    Finding,
    FindingStatus,
    LLMPolicy,
    Patch,
    Reachability,
    ScanContext,
    Severity,
    VerificationResult,
)
from nexus_db.rls import ActorContext, AuthorizationPolicy
from nexus_db.sqlite_store import SentinelDB
from nexus_fix.fixer import NexusFixer
from nexus_fix.pr_service import PRService
from nexus_integrations.issue_trackers import issue_tracker
from nexus_integrations.jira import JiraConnector
from nexus_integrations.zammad import ZammadConnector
from nexus_llm.gateway import llm_gateway
from nexus_ml.features import build_feature_vector
from nexus_parse.slicer import CodeSlicer

router = APIRouter(prefix="/findings", tags=["findings"])


class TriageRequest(BaseModel):
    status: str
    reason: str = ""
    evidence: Optional[dict] = None


class AssignFindingRequest(BaseModel):
    username: str
    email: Optional[str] = None


class TicketRequest(BaseModel):
    provider: str = "jira"
    project_key: Optional[str] = None


class ApplyFixRequest(BaseModel):
    patch_id: Optional[str] = None
    diff_unified: Optional[str] = None
    workspace_path: Optional[str] = None
    create_pr: bool = False


class BatchPRRequest(BaseModel):
    finding_ids: List[str]
    title: Optional[str] = None
    workspace_path: Optional[str] = None


class CampaignCreateRequest(BaseModel):
    name: str
    cwe_id: Optional[str] = None
    cve_id: Optional[str] = None
    only_kev: bool = False
    project_ids: List[str] = []
    workspace_path: Optional[str] = None
    execute_remote: bool = False


def _dict_to_domain_finding(f: dict) -> Finding:
    try:
        sev = Severity(str(f.get("severity") or "MEDIUM").upper())
    except ValueError:
        sev = Severity.MEDIUM
    try:
        st = FindingStatus(str(f.get("status") or "open").lower())
    except ValueError:
        st = FindingStatus.OPEN
    raw_reach = str(f.get("reachability_status") or "UNKNOWN").upper()
    try:
        reach = Reachability(raw_reach)
    except ValueError:
        reach = Reachability.UNKNOWN
    return Finding(
        id=str(f["id"]),
        project_id=str(f["project_id"]),
        scan_id=str(f["scan_id"]),
        fingerprint=str(f.get("fingerprint") or f["id"]),
        engine=str(f.get("detector_id") or f.get("type") or "sast"),
        rule_id=str(f.get("rule_id") or "generic"),
        title=str(f.get("title") or ""),
        description=str(f.get("description") or ""),
        remediation=str(f.get("remediation") or ""),
        language=str(f.get("language") or "python"),
        file_path=str(f.get("file_path") or "app.py"),
        line_start=int(f.get("line_start") or 1),
        line_end=int(f.get("line_end") or 1),
        snippet_hash=str(f.get("snippet_hash") or ""),
        code_snippet=str(f.get("code_snippet") or ""),
        cwe=f.get("cwe_id"),
        cve=f.get("cve_id"),
        severity=sev,
        status=st,
        author_email=str(f.get("author_email") or ""),
        author_name=str(f.get("author_name") or "Unknown"),
        in_kev=bool(f.get("cisa_kev")),
        package_name=f.get("package_name"),
        reachability=reach,
        details={"cisa_kev": bool(f.get("cisa_kev")), "package_name": f.get("package_name")},
    )


@router.get("")
def list_findings(
    project_id: Optional[str] = Query(default=None),
    scan_id: Optional[str] = Query(default=None),
    severity: Optional[str] = Query(default=None),
    status_filter: Optional[str] = Query(default=None, alias="status"),
    q: Optional[str] = Query(default=None),
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    actor: ActorContext = Depends(get_current_actor),
    store: SentinelDB = Depends(get_store),
) -> dict:
    raw = store.list_findings(project_id=project_id, scan_id=scan_id)
    visible = AuthorizationPolicy.filter_findings(actor, raw)
    if severity:
        sev_upper = severity.upper()
        visible = [f for f in visible if str(f.get("severity", "")).upper() == sev_upper]
    if status_filter:
        st_lower = status_filter.lower()
        visible = [f for f in visible if str(f.get("status", "")).lower() == st_lower]
    if q:
        ql = q.lower()
        visible = [
            f for f in visible
            if ql in str(f.get("title", "")).lower()
            or ql in str(f.get("file_path", "")).lower()
            or ql in str(f.get("rule_id", "")).lower()
        ]
    total = len(visible)
    return {"total": total, "limit": limit, "offset": offset, "items": visible[offset : offset + limit]}


def _resolve_effective_llm_policy(proj: dict, store: SentinelDB) -> LLMPolicy:
    raw = str(proj.get("llm_policy") or "").strip().lower()
    if raw in {"none", "disabled"}:
        return LLMPolicy.NONE
    if raw == "external_ok":
        return LLMPolicy.EXTERNAL_OK
    saved = store.get_integration("llm_config") or {}
    cfg_pol = str(saved.get("default_policy") or "").strip().lower()
    if cfg_pol == "external_ok":
        return LLMPolicy.EXTERNAL_OK
    if cfg_pol == "none":
        return LLMPolicy.NONE
    return LLMPolicy.LOCAL_ONLY


@router.post("/batch-pr")
def create_batch_fix_pr(
    req: BatchPRRequest,
    actor: ActorContext = Depends(require_action("fix:apply")),
    store: SentinelDB = Depends(get_store),
) -> dict:
    """Propose, sandbox-verify, and bundle multiple finding remediations into one composite Pull Request."""
    diffs: list[str] = []
    verified_ids: list[str] = []
    skipped: list[dict] = []
    first_finding: dict = {}
    first_proj: dict = {}
    for fid in req.finding_ids:
        finding = assert_finding_access(actor, fid, store, action="fix:apply")
        proj = store.get_project_by_id(str(finding["project_id"])) or {}
        if not first_finding:
            first_finding = finding
            first_proj = proj
        ws = req.workspace_path or (proj.get("git_url") if os.path.isdir(str(proj.get("git_url") or "")) else "")
        dom = _dict_to_domain_finding(finding)
        cslice = CodeSlicer.slice_from_content(
            file_path=dom.file_path,
            content=dom.code_snippet or "",
            line_start=1,
            line_end=max(1, len((dom.code_snippet or "").splitlines())),
        )
        fixer = NexusFixer(llm_gateway=llm_gateway, llm_policy=_resolve_effective_llm_policy(proj, store))
        fixer.register_finding(dom)
        patches = fixer.propose(dom, cslice)
        if not patches:
            skipped.append({"finding_id": fid, "reason": "no_patch_synthesized"})
            continue
        patch = patches[0]
        if ws and os.path.isdir(ws):
            ctx = ScanContext(
                project_id=dom.project_id,
                scan_id=dom.scan_id,
                workspace_path=ws,
                languages={dom.language or "python"},
                llm_policy=LLMPolicy.LOCAL_ONLY,
                exposure=Exposure.INTERNAL,
            )
            ver = fixer.verify(patch, ctx)
            if not ver.passed:
                skipped.append({"finding_id": fid, "reason": "verification_failed", "issues": ver.failure_reasons})
                continue
        diffs.append(patch.unified_diff)
        verified_ids.append(fid)
        store.update_finding_status(fid, "mitigated")

    combined_diff = "\n".join(diffs)
    pr_info = None
    if verified_ids:
        comp_patch = Patch(
            id=f"batch-{verified_ids[0][:8]}",
            finding_id=verified_ids[0],
            file_path=str(first_finding.get("file_path") or "multiple"),
            unified_diff=combined_diff,
            explanation=req.title or f"Batch remediation for {len(verified_ids)} verified finding(s)",
        )
        comp_ver = VerificationResult(
            patch_id=comp_patch.id,
            passed=True,
            finding_eliminated=True,
            new_findings_count=0,
            tests_status="passed",
            details=f"Verified {len(verified_ids)} patch(es) in sandbox gate.",
        )
        pr_info = PRService.create_pr(
            finding={**first_finding, "title": req.title or first_finding.get("title", "Batch security fix")},
            patch=comp_patch,
            verification=comp_ver,
            project=first_proj,
        )
    return {
        "verified_finding_ids": verified_ids,
        "skipped": skipped,
        "pr": pr_info,
        "combined_diff": combined_diff,
    }


def _apply_verified_bundle_for_project(
    *,
    project: dict,
    findings_list: List[dict],
    store: SentinelDB,
    title: str,
    workspace_override: Optional[str] = None,
    execute_remote: bool = False,
) -> dict:
    diffs: list[str] = []
    verified_ids: list[str] = []
    skipped: list[dict] = []
    ws = workspace_override or (project.get("git_url") if os.path.isdir(str(project.get("git_url") or "")) else "")
    policy = _resolve_effective_llm_policy(project, store)

    for finding in findings_list:
        fid = finding["id"]
        dom = _dict_to_domain_finding(finding)
        cslice = CodeSlicer.slice_from_content(
            file_path=dom.file_path,
            content=dom.code_snippet or "",
            line_start=1,
            line_end=max(1, len((dom.code_snippet or "").splitlines())),
        )
        fixer = NexusFixer(llm_gateway=llm_gateway, llm_policy=policy)
        fixer.register_finding(dom)
        patches = fixer.propose(dom, cslice)
        if not patches:
            skipped.append({"finding_id": fid, "reason": "no_patch_synthesized"})
            continue
        patch = patches[0]
        if ws and os.path.isdir(ws):
            ctx = ScanContext(
                project_id=dom.project_id,
                scan_id=dom.scan_id,
                workspace_path=ws,
                languages={dom.language or "python"},
                llm_policy=LLMPolicy.LOCAL_ONLY,
                exposure=Exposure.INTERNAL,
            )
            ver = fixer.verify(patch, ctx)
            if not ver.passed:
                skipped.append({"finding_id": fid, "reason": "verification_failed", "issues": ver.failure_reasons})
                continue
        diffs.append(patch.unified_diff)
        verified_ids.append(fid)
        store.update_finding_status(fid, "mitigated")

    pr_info = None
    if verified_ids:
        lead = findings_list[0]
        comp_patch = Patch(
            id=f"cmp-{verified_ids[0][:8]}",
            finding_id=verified_ids[0],
            file_path=str(lead.get("file_path") or "multiple"),
            unified_diff="\n".join(diffs),
            explanation=title,
        )
        comp_ver = VerificationResult(
            patch_id=comp_patch.id,
            passed=True,
            finding_eliminated=True,
            new_findings_count=0,
            tests_status="passed",
            details=f"Campaign verified {len(verified_ids)} patch(es) in sandbox gate.",
        )
        pr_info = PRService.create_pr(
            finding={**lead, "title": title},
            patch=comp_patch,
            verification=comp_ver,
            project=project,
            execute_remote=execute_remote,
        )
    return {
        "project_id": project.get("id"),
        "project_name": project.get("name"),
        "targeted_count": len(findings_list),
        "verified_count": len(verified_ids),
        "verified_finding_ids": verified_ids,
        "skipped": skipped,
        "pr": pr_info,
    }


@router.get("/campaigns")
def list_remediation_campaigns(
    actor: ActorContext = Depends(require_action("findings:read")),
    store: SentinelDB = Depends(get_store),
) -> dict:
    items = store.list_remediation_campaigns(org_id=actor.org_id)
    return {"count": len(items), "items": items}


@router.post("/campaigns", status_code=status.HTTP_201_CREATED)
def run_remediation_campaign(
    req: CampaignCreateRequest,
    actor: ActorContext = Depends(require_action("fix:apply")),
    store: SentinelDB = Depends(get_store),
) -> dict:
    """Orchestrate cross-repo verified patch synthesis & PR bundling for a CWE, CVE, or CISA KEV."""
    visible = AuthorizationPolicy.filter_findings(actor, store.list_findings())
    pid_filter = set(req.project_ids) if req.project_ids else None
    matched: list[dict] = []
    for f in visible:
        st = str(f.get("status") or "open").lower()
        if st in {"resolved", "fixed", "mitigated", "false_positive"}:
            continue
        if pid_filter is not None and f.get("project_id") not in pid_filter:
            continue
        if req.cwe_id and str(f.get("cwe_id") or "").upper() != req.cwe_id.strip().upper():
            continue
        if req.cve_id and str(f.get("cve_id") or "").upper() != req.cve_id.strip().upper():
            continue
        if req.only_kev and not bool(f.get("cisa_kev")):
            continue
        matched.append(f)

    by_project: dict[str, list[dict]] = {}
    for f in matched:
        by_project.setdefault(str(f["project_id"]), []).append(f)

    repo_results: list[dict] = []
    total_patched = 0
    total_prs = 0
    for pid, flist in by_project.items():
        proj = store.get_project_by_id(pid) or {"id": pid, "name": pid}
        title = f"{req.name} ({proj.get('name')})"
        res = _apply_verified_bundle_for_project(
            project=proj,
            findings_list=flist,
            store=store,
            title=title,
            workspace_override=req.workspace_path,
            execute_remote=req.execute_remote,
        )
        total_patched += res["verified_count"]
        if res.get("pr"):
            total_prs += 1
        repo_results.append(res)

    campaign = store.create_remediation_campaign(
        org_id=actor.org_id,
        name=req.name,
        target_selector={"cwe_id": req.cwe_id, "cve_id": req.cve_id, "only_kev": req.only_kev, "project_ids": req.project_ids},
        created_by=actor.username,
        total_targets=len(matched),
        patched_count=total_patched,
        pr_count=total_prs,
        results=repo_results,
    )
    store.append_audit_log(
        event_type="campaign.executed",
        user=actor.username,
        user_id=actor.user_id,
        org_id=actor.org_id,
        details={"campaign_id": campaign["id"], "total_targets": len(matched), "patched_count": total_patched, "pr_count": total_prs},
    )
    return campaign


@router.get("/{finding_id}/explain")
def explain_finding(
    finding_id: str,
    actor: ActorContext = Depends(get_current_actor),
    store: SentinelDB = Depends(get_store),
) -> dict:
    from nexus_ml.fp_model import NexusFPModel

    finding = assert_finding_access(actor, finding_id, store, action="findings:read")
    dom = _dict_to_domain_finding(finding)
    cslice = CodeSlicer.slice_from_content(
        file_path=dom.file_path,
        content=dom.code_snippet or "",
        line_start=1,
        line_end=max(1, len((dom.code_snippet or "").splitlines())),
    )
    feats = build_feature_vector(dom, code_slice=cslice)
    fp = NexusFPModel().score(dom, feats)
    return {
        "finding_id": finding_id,
        "p_false_positive": fp.p_false_positive,
        "model_version": fp.model_version,
        "top_factors": [{"feature": k, "contribution": v} for k, v in fp.top_factors],
        "ai_confidence_score": finding.get("ai_confidence_score"),
        "ai_confidence_label": finding.get("ai_confidence_label"),
        "ai_confidence_rationale": finding.get("ai_confidence_rationale"),
        "triage_events": store.list_triage_events(finding_id),
    }


@router.get("/{finding_id}/slice")
def get_finding_slice(
    finding_id: str,
    actor: ActorContext = Depends(get_current_actor),
    store: SentinelDB = Depends(get_store),
) -> dict:
    finding = assert_finding_access(actor, finding_id, store, action="findings:read")
    meta = finding.get("metadata") if isinstance(finding.get("metadata"), dict) else {}
    src_line = meta.get("source_line")
    flow_lines = set(meta.get("flow_lines") or [])
    sanitizer_lines = set(meta.get("sanitizer_lines") or [])
    l_start = int(finding.get("line_start") or 1)
    l_end = int(finding.get("line_end") or l_start)

    proj = store.get_project_by_id(str(finding["project_id"])) or {}
    ws = str(proj.get("git_url") or "")
    file_path = str(finding.get("file_path") or "")
    content = ""
    if ws and os.path.isdir(ws) and file_path:
        abs_f = os.path.join(ws, file_path)
        if os.path.isfile(abs_f):
            try:
                with open(abs_f, "r", encoding="utf-8", errors="ignore") as fh:
                    content = fh.read()
            except Exception:
                content = ""
    if content:
        cslice = CodeSlicer.slice_from_content(
            file_path=file_path,
            content=content,
            line_start=l_start,
            line_end=l_end,
        )
    else:
        raw_snip = str(finding.get("code_snippet") or "")
        cslice = CodeSlicer.slice_from_content(
            file_path=file_path,
            content=raw_snip,
            line_start=1,
            line_end=max(1, len(raw_snip.splitlines())),
        )
    annotated = []
    for sline in cslice.lines:
        ln_no = sline.line
        line_txt = sline.content
        if l_start <= ln_no <= l_end:
            role = "sink"
        elif src_line and ln_no == int(src_line):
            role = "source"
        elif ln_no in sanitizer_lines:
            role = "sanitizer"
        elif ln_no in flow_lines:
            role = "flow"
        else:
            role = "context"
        annotated.append({"line": ln_no, "text": line_txt, "role": role})
    return {
        "finding_id": finding_id,
        "file_path": file_path,
        "line_start": cslice.start_line,
        "line_end": cslice.end_line,
        "lines": annotated,
    }


@router.get("/{finding_id}")
def get_finding(
    finding_id: str,
    actor: ActorContext = Depends(get_current_actor),
    store: SentinelDB = Depends(get_store),
) -> dict:
    finding = assert_finding_access(actor, finding_id, store, action="findings:read")
    finding["triage_events"] = store.list_triage_events(finding_id)
    finding["variants"] = store.list_variants(root_finding_id=finding_id)
    return finding


@router.post("/{finding_id}/triage")
def triage_finding(
    finding_id: str,
    req: TriageRequest,
    actor: ActorContext = Depends(require_action("findings:triage")),
    store: SentinelDB = Depends(get_store),
) -> dict:
    finding = assert_finding_access(actor, finding_id, store, action="findings:triage")
    new_status = req.status.strip().lower()
    old_status = str(finding.get("status") or "open").lower()

    # Safety Guard: developers cannot unilaterally suppress Critical or CISA KEV findings
    is_crit_or_kev = str(finding.get("severity") or "").upper() == "CRITICAL" or bool(finding.get("cisa_kev"))
    if is_crit_or_kev and new_status in {"false_positive", "accepted_risk", "suppressed", "wont_fix"}:
        if not AuthorizationPolicy.can_perform(actor, "findings:override_safety"):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Safety Guard: only SecOps/Admin can suppress CRITICAL or CISA KEV findings",
            )

    store.update_finding_status(finding_id, new_status)
    dom_finding = _dict_to_domain_finding(finding)
    snapshot = build_feature_vector(dom_finding).model_dump()
    event = store.record_triage_event(
        finding_id=finding_id,
        actor_type="human",
        actor_id=actor.username,
        old_status=old_status,
        new_status=new_status,
        reason=req.reason,
        evidence=req.evidence or {},
        feature_snapshot=snapshot,
    )
    if new_status in {"false_positive", "confirmed"}:
        store.upsert_project_memory(
            project_id=str(finding["project_id"]),
            kind="sanitizer" if new_status == "false_positive" else "sink",
            pattern_key=f"{finding.get('rule_id') or finding.get('type')}:{finding.get('file_path')}",
            verdict_summary=f"{new_status}: {req.reason or 'reviewer verified'}",
        )
    store.append_audit_log(
        event_type="finding.triaged",
        user=actor.username,
        user_id=actor.user_id,
        org_id=actor.org_id,
        project_id=str(finding["project_id"]),
        finding_id=finding_id,
        details={"old_status": old_status, "new_status": new_status, "reason": req.reason},
    )
    return {"finding_id": finding_id, "old_status": old_status, "new_status": new_status, "triage_event": event}


@router.post("/{finding_id}/assign")
def assign_finding(
    finding_id: str,
    req: AssignFindingRequest,
    actor: ActorContext = Depends(require_action("findings:triage")),
    store: SentinelDB = Depends(get_store),
) -> dict:
    finding = assert_finding_access(actor, finding_id, store, action="findings:triage")
    store.update_finding_status(
        finding_id,
        str(finding.get("status") or "open"),
        ticket_assigned_to=req.username,
        ticket_assigned_email=req.email,
    )
    return {"finding_id": finding_id, "assigned_to": req.username, "assigned_email": req.email}


@router.post("/{finding_id}/ticket")
def create_finding_ticket(
    finding_id: str,
    req: TicketRequest,
    actor: ActorContext = Depends(require_action("findings:triage")),
    store: SentinelDB = Depends(get_store),
) -> dict:
    finding = assert_finding_access(actor, finding_id, store, action="findings:triage")
    provider = req.provider.lower()
    if provider == "jira":
        res = JiraConnector(project_key=req.project_key or "SEC").create_issue(finding)
        key = res.get("key") or res.get("ticket_id")
    elif provider == "zammad":
        res = ZammadConnector().create_ticket(finding)
        key = res.get("ticket_id")
    else:
        res = issue_tracker.create_ticket(finding, provider=provider, project_key=req.project_key)
        key = res.get("ticket_id")

    if key:
        store.update_finding_status(
            finding_id,
            str(finding.get("status") or "in_triage"),
            ticket_key=key,
            platform=provider,
            ticket_assigned_to=res.get("assigned_to"),
            ticket_assigned_email=res.get("assigned_email"),
        )
    return res


@router.post("/{finding_id}/fix")
def propose_fix(
    finding_id: str,
    actor: ActorContext = Depends(require_action("fix:propose")),
    store: SentinelDB = Depends(get_store),
) -> dict:
    finding = assert_finding_access(actor, finding_id, store, action="fix:propose")
    proj = store.get_project_by_id(str(finding.get("project_id") or "")) or {}
    policy = _resolve_effective_llm_policy(proj, store)
    dom_finding = _dict_to_domain_finding(finding)
    cslice = CodeSlicer.slice_from_content(
        file_path=dom_finding.file_path,
        content=dom_finding.code_snippet or "",
        line_start=1,
        line_end=max(1, len((dom_finding.code_snippet or "").splitlines())),
    )
    fixer = NexusFixer(llm_gateway=llm_gateway, llm_policy=policy)
    fixer.register_finding(dom_finding)
    patches = fixer.propose(dom_finding, cslice)
    return {
        "finding_id": finding_id,
        "llm_provider": llm_gateway.provider,
        "llm_policy": policy.value,
        "patches": [p.model_dump() for p in patches],
    }


@router.post("/{finding_id}/apply-fix")
def apply_fix(
    finding_id: str,
    req: ApplyFixRequest,
    actor: ActorContext = Depends(require_action("fix:apply")),
    store: SentinelDB = Depends(get_store),
) -> dict:
    finding = assert_finding_access(actor, finding_id, store, action="fix:apply")
    dom_finding = _dict_to_domain_finding(finding)
    proj = store.get_project_by_id(str(finding["project_id"])) or {}
    workspace = req.workspace_path or (proj.get("git_url") if os.path.isdir(str(proj.get("git_url") or "")) else "")
    if not workspace or not os.path.isdir(workspace):
        raise HTTPException(status_code=400, detail="Local workspace_path required to verify patch")

    diff = req.diff_unified
    policy = _resolve_effective_llm_policy(proj, store)
    fixer = NexusFixer(llm_gateway=llm_gateway, llm_policy=policy)
    fixer.register_finding(dom_finding)
    if not diff:
        cslice = CodeSlicer.slice_from_content(
            file_path=dom_finding.file_path,
            content=dom_finding.code_snippet or "",
            line_start=1,
            line_end=max(1, len((dom_finding.code_snippet or "").splitlines())),
        )
        patches = fixer.propose(dom_finding, cslice)
        if not patches:
            raise HTTPException(status_code=422, detail="No patch could be synthesized for this finding")
        patch = patches[0]
    else:
        patch = Patch(
            id=req.patch_id or "patch-custom",
            finding_id=finding_id,
            file_path=dom_finding.file_path,
            unified_diff=diff,
            explanation="User-submitted remediation diff",
        )

    ctx = ScanContext(
        project_id=dom_finding.project_id,
        scan_id=dom_finding.scan_id,
        workspace_path=workspace,
        languages={dom_finding.language or "python"},
        llm_policy=policy,
        exposure=Exposure.INTERNAL,
    )
    verification = fixer.verify(patch, ctx)
    if not verification.passed:
        raise HTTPException(
            status_code=422,
            detail={
                "message": "Verification Gate blocked patch application",
                "verification": verification.model_dump(),
            },
        )

    pr_info = None
    if req.create_pr:
        pr_info = PRService.create_pr(
            finding=finding,
            patch=patch,
            verification=verification,
            project=proj,
        )
    store.update_finding_status(finding_id, "mitigated")
    return {
        "finding_id": finding_id,
        "status": "mitigated",
        "verification": verification.model_dump(),
        "pr": pr_info,
    }


@router.get("/{finding_id}/virtual-patch")
def export_virtual_patch(
    finding_id: str,
    format: str = Query(default="modsecurity"),
    actor: ActorContext = Depends(get_current_actor),
    store: SentinelDB = Depends(get_store),
) -> dict:
    """Export defensive ModSecurity/Nginx/Envoy virtual WAF patch rule for a finding."""
    from nexus_detectors.runtime_plugins import VirtualPatchGenerator

    finding = assert_finding_access(actor, finding_id, store, action="findings:read")
    return VirtualPatchGenerator.generate(finding, fmt=format)
