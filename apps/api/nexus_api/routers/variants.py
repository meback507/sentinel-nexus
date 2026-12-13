"""Variant discovery & Rule Induction endpoints (/api/v1/variants, /api/v1/rules/induce)."""

from __future__ import annotations

import os
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel

from nexus_api.deps import assert_finding_access, get_current_actor, get_store, require_action
from nexus_api.routers.findings import _dict_to_domain_finding
from nexus_core.models import Exposure, LLMPolicy, ScanContext
from nexus_db.rls import ActorContext, AuthorizationPolicy
from nexus_db.sqlite_store import SentinelDB
from nexus_llm.gateway import llm_gateway
from nexus_parse.slicer import CodeSlicer
from nexus_variants.engine import NexusVariantEngine
from nexus_variants.rule_induction import induce_rule_from_finding

router = APIRouter(tags=["variants"])


class VariantSearchRequest(BaseModel):
    finding_id: str
    workspace_path: Optional[str] = None


class ConfirmVariantRequest(BaseModel):
    confirmed: bool = True
    induce_rule: bool = False


class InduceRuleRequest(BaseModel):
    finding_id: str
    use_llm: bool = True


@router.post("/variants/search")
def search_variants(
    req: VariantSearchRequest,
    actor: ActorContext = Depends(require_action("findings:triage")),
    store: SentinelDB = Depends(get_store),
) -> dict:
    finding = assert_finding_access(actor, req.finding_id, store)
    proj = store.get_project_by_id(str(finding["project_id"])) or {}
    ws = req.workspace_path or (proj.get("git_url") if os.path.isdir(str(proj.get("git_url") or "")) else "")
    if not ws or not os.path.isdir(ws):
        raise HTTPException(status_code=400, detail="Local workspace_path required to run variant search")

    dom_finding = _dict_to_domain_finding(finding)
    engine = NexusVariantEngine(llm_gateway=llm_gateway)
    indexed = engine.index_workspace(dom_finding.project_id, ws)
    engine.index(dom_finding, confirmed=True)
    ctx = ScanContext(
        project_id=dom_finding.project_id,
        scan_id=dom_finding.scan_id,
        workspace_path=ws,
        exposure=Exposure.INTERNAL,
        llm_policy=LLMPolicy.LOCAL_ONLY,
    )
    matches = engine.find_variants(dom_finding, ctx)
    saved = [
        store.save_variant(
            root_finding_id=dom_finding.id,
            project_id=dom_finding.project_id,
            file_path=m.candidate_file,
            start_line=m.line_start,
            end_line=m.line_end,
            match_tier=m.tier.value,
            similarity=m.combined_score,
        )
        for m in matches
    ]
    return {"finding_id": req.finding_id, "indexed_functions": indexed, "matches": [m.model_dump() for m in matches], "saved": saved}


@router.get("/variants/{finding_id}")
def get_variants_for_finding(
    finding_id: str,
    actor: ActorContext = Depends(get_current_actor),
    store: SentinelDB = Depends(get_store),
) -> dict:
    assert_finding_access(actor, finding_id, store)
    return {"finding_id": finding_id, "variants": store.list_variants(root_finding_id=finding_id)}


@router.post("/variants/{variant_id}/confirm")
def confirm_variant(
    variant_id: str,
    req: ConfirmVariantRequest,
    actor: ActorContext = Depends(require_action("findings:triage")),
    store: SentinelDB = Depends(get_store),
) -> dict:
    variants = [v for v in store.list_variants() if v["id"] == variant_id]
    if not variants:
        raise HTTPException(status_code=404, detail="Variant not found")
    v = variants[0]
    if not AuthorizationPolicy.can_access_project(actor, str(v["project_id"])):
        raise HTTPException(status_code=403, detail="Access denied")
    store.confirm_variant(variant_id, req.confirmed, actor.username)

    promoted_finding = None
    if req.confirmed and not v.get("candidate_finding_id"):
        root = store.get_finding_by_id(v["root_finding_id"])
        if root:
            from nexus_core.models import VariantMatch, VariantTier
            dom = _dict_to_domain_finding(root)
            vm = VariantMatch(
                source_finding_id=dom.id,
                candidate_file=str(v.get("file_path") or dom.file_path),
                candidate_symbol=str(v.get("file_path") or "variant"),
                line_start=int(v.get("start_line") or 1),
                line_end=int(v.get("end_line") or 1),
                tier=VariantTier(str(v.get("match_tier") or "semantic")),
                sim_structural=float(v.get("similarity") or 0.8),
                sim_semantic=float(v.get("similarity") or 0.8),
                sim_embedding=float(v.get("similarity") or 0.8),
                combined_score=float(v.get("similarity") or 0.8),
                status="likely_variant",
                snippet=dom.code_snippet or "",
            )
            new_dom = NexusVariantEngine.promote_variant_to_finding(
                dom, vm, scan_id=dom.scan_id, project_id=dom.project_id
            )
            promoted_finding = store.save_promoted_finding(
                {
                    "id": new_dom.id,
                    "scan_id": new_dom.scan_id,
                    "project_id": new_dom.project_id,
                    "type": "sast",
                    "detector_id": "variant",
                    "title": new_dom.title,
                    "description": new_dom.description,
                    "remediation": new_dom.remediation,
                    "severity": new_dom.severity.value,
                    "cwe_id": new_dom.cwe,
                    "language": new_dom.language,
                    "file_path": new_dom.file_path,
                    "line_start": new_dom.line_start,
                    "line_end": new_dom.line_end,
                    "code_snippet": new_dom.code_snippet,
                    "snippet_hash": new_dom.snippet_hash,
                    "standards": new_dom.standards,
                    "status": "open",
                    "fingerprint": new_dom.fingerprint,
                    "rule_id": new_dom.rule_id,
                    "origin": "variant",
                    "variant_of": dom.id,
                    "details": new_dom.details,
                }
            )
            store.link_variant_finding(variant_id, new_dom.id)

    induced = None
    if req.confirmed and req.induce_rule:
        root = store.get_finding_by_id(v["root_finding_id"])
        if root:
            dom = _dict_to_domain_finding(root)
            cslice = CodeSlicer.slice_from_content(
                file_path=dom.file_path,
                content=dom.code_snippet or "",
                line_start=1,
                line_end=max(1, len((dom.code_snippet or "").splitlines())),
            )
            proposal = induce_rule_from_finding(dom, cslice, llm_gateway=llm_gateway, llm_policy=LLMPolicy.LOCAL_ONLY)
            induced = store.save_learned_rule(
                {
                    "org_id": actor.org_id,
                    "project_id": dom.project_id,
                    "source_finding_id": dom.id,
                    "name": proposal.rule_id,
                    "yaml_body": proposal.rule_yaml,
                    "pattern_regex": proposal.regex,
                    "language": proposal.language,
                    "status": "candidate",
                    "created_by": actor.username,
                }
            )
    return {
        "variant_id": variant_id,
        "confirmed": req.confirmed,
        "promoted_finding": promoted_finding,
        "induced_rule": induced,
    }


@router.post("/variants/{variant_id}/reject")
def reject_variant(
    variant_id: str,
    actor: ActorContext = Depends(require_action("findings:triage")),
    store: SentinelDB = Depends(get_store),
) -> dict:
    variants = [v for v in store.list_variants() if v["id"] == variant_id]
    if not variants:
        raise HTTPException(status_code=404, detail="Variant not found")
    v = variants[0]
    if not AuthorizationPolicy.can_access_project(actor, str(v["project_id"])):
        raise HTTPException(status_code=403, detail="Access denied")
    store.confirm_variant(variant_id, False, actor.username)
    if v.get("candidate_finding_id"):
        store.update_finding_status(str(v["candidate_finding_id"]), "false_positive")
        store.evaluate_and_retire_learned_rules()
    return {"variant_id": variant_id, "confirmed": False, "rejected_by": actor.username}


@router.post("/rules/induce")
def induce_rule(
    req: InduceRuleRequest,
    actor: ActorContext = Depends(require_action("rules:write")),
    store: SentinelDB = Depends(get_store),
) -> dict:
    finding = assert_finding_access(actor, req.finding_id, store)
    dom = _dict_to_domain_finding(finding)
    cslice = CodeSlicer.slice_from_content(
        file_path=dom.file_path,
        content=dom.code_snippet or "",
        line_start=1,
        line_end=max(1, len((dom.code_snippet or "").splitlines())),
    )
    policy = LLMPolicy.LOCAL_ONLY if req.use_llm else LLMPolicy.NONE
    proposal = induce_rule_from_finding(dom, cslice, llm_gateway=llm_gateway, llm_policy=policy)
    saved = store.save_learned_rule(
        {
            "org_id": actor.org_id,
            "project_id": dom.project_id,
            "source_finding_id": dom.id,
            "name": proposal.rule_id,
            "yaml_body": proposal.rule_yaml,
            "pattern_regex": proposal.regex,
            "language": proposal.language,
            "status": "candidate",
            "created_by": actor.username,
        }
    )
    return {"proposal": proposal.model_dump(), "saved_rule": saved}
