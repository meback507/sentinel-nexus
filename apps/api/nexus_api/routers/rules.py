"""Rules Studio, NL Rule Synthesis, Learned Rule Promotion, and SonarQube RSPEC API (/api/v1/rules)."""

from __future__ import annotations

from typing import List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, Field

from nexus_api.deps import get_current_actor, get_store, require_action
from nexus_db.rls import ActorContext
from nexus_db.sqlite_store import SentinelDB
from nexus_rules.nl_generator import NLRuleGenerator
from nexus_rules.open_rule_db import open_rule_db
from nexus_rules.validator import validate_rule

router = APIRouter(prefix="/rules", tags=["rules"])


class CreateRuleRequest(BaseModel):
    name: str
    regex: str
    severity: str = "HIGH"
    languages: List[str] = Field(default_factory=lambda: ["python"])
    cwe: str = "CWE-20"
    description: str = ""
    remediation: str = ""
    project_id: Optional[str] = None
    positive_samples: List[str] = Field(default_factory=list)
    negative_samples: List[str] = Field(default_factory=list)


class NLRuleRequest(BaseModel):
    prompt: str
    ecosystem: str = "auto"
    project_id: Optional[str] = None
    save: bool = False


class RuleTestRequest(BaseModel):
    rule_yaml: Optional[str] = None
    regex: Optional[str] = None
    sample_code: str
    language: str = "python"


@router.get("")
def list_rules(
    project_id: Optional[str] = Query(default=None),
    actor: ActorContext = Depends(require_action("rules:read")),
    store: SentinelDB = Depends(get_store),
) -> dict:
    return {
        "custom_rules": store.list_rules(project_id=project_id, include_global=True),
        "learned_rules": store.list_learned_rules(org_id=actor.org_id),
        "open_rules_stats": open_rule_db.get_database_stats(),
    }


@router.post("", status_code=status.HTTP_201_CREATED)
def create_rule(
    req: CreateRuleRequest,
    actor: ActorContext = Depends(require_action("rules:write")),
    store: SentinelDB = Depends(get_store),
) -> dict:
    rule_dict = req.model_dump()
    validation = validate_rule(
        rule_dict,
        positive_snippets=req.positive_samples or [req.regex],
        negative_snippets=req.negative_samples,
    )
    if not validation.passed:
        raise HTTPException(status_code=422, detail={"errors": validation.errors})
    saved = store.save_rule(rule_dict)
    store.append_audit_log(
        event_type="rule.created",
        user=actor.username,
        user_id=actor.user_id,
        org_id=actor.org_id,
        details={"rule_id": saved["id"], "name": req.name},
    )
    return {"rule": saved, "validation": validation.model_dump()}


@router.get("/learned")
def list_learned_rules(
    rule_status: Optional[str] = Query(default=None, alias="status"),
    actor: ActorContext = Depends(require_action("rules:read")),
    store: SentinelDB = Depends(get_store),
) -> list[dict]:
    return store.list_learned_rules(org_id=actor.org_id, status=rule_status)


@router.post("/learned/{rule_id}/promote")
def promote_learned_rule(
    rule_id: str,
    actor: ActorContext = Depends(require_action("rules:write")),
    store: SentinelDB = Depends(get_store),
) -> dict:
    rules = [r for r in store.list_learned_rules(org_id=actor.org_id) if r["id"] == rule_id]
    if not rules:
        raise HTTPException(status_code=404, detail="Learned rule not found")
    rule = rules[0]
    val = validate_rule(
        {"regex": rule.get("pattern_regex") or "", "name": rule["name"], "yaml_representation": rule["yaml_body"]},
        positive_snippets=[],
        negative_snippets=[],
    )
    if not val.passed:
        raise HTTPException(status_code=422, detail={"errors": val.errors})
    store.update_learned_rule_status(rule_id, "promoted", precision_eval=rule.get("precision_eval") or 1.0)
    return {"rule_id": rule_id, "status": "promoted", "validation": val.model_dump()}


@router.post("/nl-generate")
def nl_generate_rule(
    req: NLRuleRequest,
    actor: ActorContext = Depends(require_action("rules:write")),
    store: SentinelDB = Depends(get_store),
) -> dict:
    generated = NLRuleGenerator.generate_from_text(req.prompt, target_ecosystem=req.ecosystem)
    if req.save:
        if req.project_id:
            generated["project_id"] = req.project_id
        generated = store.save_rule(generated)
    return generated


@router.post("/test")
def test_rule_snippet(
    req: RuleTestRequest,
    actor: ActorContext = Depends(require_action("rules:read")),
) -> dict:
    target = req.rule_yaml or {"regex": req.regex or ""}
    return NLRuleGenerator.test_rule_against_code(target, req.sample_code, language=req.language)


@router.get("/sonar")
def list_sonar_rules(
    language: Optional[str] = Query(default=None),
    actor: ActorContext = Depends(require_action("rules:read")),
) -> list[dict]:
    return open_rule_db.get_all_rules(language=language, active_only=False)
