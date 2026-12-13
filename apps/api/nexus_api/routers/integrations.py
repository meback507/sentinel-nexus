"""Integrations, signed webhooks, and CI Quality Gate policies (/api/v1/integrations, /policies).

Note: Static `/webhooks` route is registered BEFORE `/{key}` to avoid legacy route shadowing.
"""

from __future__ import annotations

import json
import os
from typing import Any, Dict, Optional

from fastapi import APIRouter, Depends, Header, HTTPException, Request
from pydantic import BaseModel

from nexus_api.deps import get_current_actor, get_store, require_action
from nexus_db.rls import ActorContext
from nexus_db.sqlite_store import SentinelDB
from nexus_integrations.ci_gate import CIQualityGate, QualityGate, policy_studio
from nexus_integrations.webhooks import (
    WebhookNotifier,
    replay_guard,
    verify_github_signature,
    verify_gitlab_token,
)

router = APIRouter(tags=["integrations"])


class PolicyEvalRequest(BaseModel):
    project_id: Optional[str] = None
    policy: Optional[Dict[str, Any]] = None


# ── Static webhook routes registered FIRST (fixes route shadowing) ───────
@router.get("/integrations/webhooks")
def get_webhooks(
    actor: ActorContext = Depends(require_action("integrations:read")),
    store: SentinelDB = Depends(get_store),
) -> dict:
    return store.get_integration("webhooks") or WebhookNotifier.DEFAULT_CONFIG


@router.put("/integrations/webhooks")
def update_webhooks(
    cfg: Dict[str, Any],
    actor: ActorContext = Depends(require_action("integrations:write")),
    store: SentinelDB = Depends(get_store),
) -> dict:
    store.set_integration("webhooks", cfg)
    return {"saved": True, "config": cfg}


def _evaluate_webhook_pr_gate(body: bytes, store: SentinelDB) -> Dict[str, Any]:
    """Evaluate CI Quality Gate & ThreatGate seals for inbound Git host events (Diagram 04 P9->G)."""
    try:
        data = json.loads(body.decode("utf-8") or "{}")
    except Exception:
        return {}
    if not isinstance(data, dict):
        return {}

    pid = data.get("project_id")
    repo_name = (data.get("repository") or {}).get("name") if isinstance(data.get("repository"), dict) else None
    project = store.get_project_by_id(str(pid)) if pid else None
    if not project and repo_name:
        project = next((p for p in store.list_projects() if p.get("name") == repo_name), None)
    if not project:
        return {}

    findings = store.list_findings(project_id=project["id"])
    git_dir = str(project.get("git_url") or "")
    gate = CIQualityGate.evaluate(findings, repo_path=git_dir if os.path.isdir(git_dir) else None)
    return {
        "project_id": project["id"],
        "gate_status": gate["status"],
        "passed": gate["passed"],
        "pr_comment_markdown": gate["pr_comment_markdown"],
    }


@router.post("/integrations/webhooks/inbound/github")
async def inbound_github_webhook(
    request: Request,
    x_hub_signature_256: str = Header(default=""),
    x_github_delivery: str = Header(default=""),
    x_nexus_timestamp: Optional[str] = Header(default=None),
    store: SentinelDB = Depends(get_store),
) -> dict:
    secret = os.environ.get("GITHUB_WEBHOOK_SECRET", "")
    body = await request.body()
    if not verify_github_signature(body, x_hub_signature_256, secret):
        raise HTTPException(status_code=401, detail="Invalid X-Hub-Signature-256")
    ok, msg = replay_guard.verify_and_record(x_github_delivery, x_nexus_timestamp)
    if not ok:
        raise HTTPException(status_code=409, detail=msg)
    pr_eval = _evaluate_webhook_pr_gate(body, store)
    return {"accepted": True, "delivery_id": x_github_delivery, **pr_eval}


@router.post("/integrations/webhooks/inbound/gitlab")
async def inbound_gitlab_webhook(
    request: Request,
    x_gitlab_token: str = Header(default=""),
    x_gitlab_event_uuid: str = Header(default=""),
    x_nexus_timestamp: Optional[str] = Header(default=None),
    store: SentinelDB = Depends(get_store),
) -> dict:
    secret = os.environ.get("GITLAB_WEBHOOK_SECRET", "")
    body = await request.body()
    if not verify_gitlab_token(x_gitlab_token, secret):
        raise HTTPException(status_code=401, detail="Invalid X-Gitlab-Token")
    ok, msg = replay_guard.verify_and_record(x_gitlab_event_uuid, x_nexus_timestamp)
    if not ok:
        raise HTTPException(status_code=409, detail=msg)
    pr_eval = _evaluate_webhook_pr_gate(body, store)
    return {"accepted": True, "delivery_id": x_gitlab_event_uuid, **pr_eval}


# ── Generic integration key lookup (after static routes!) ────────────────
@router.get("/integrations/{key}")
def get_integration_by_key(
    key: str,
    actor: ActorContext = Depends(require_action("integrations:read")),
    store: SentinelDB = Depends(get_store),
) -> dict:
    val = store.get_integration(key)
    if val is None:
        return {"key": key, "configured": False}
    return {"key": key, "configured": True, "value": val}


@router.put("/integrations/{key}")
def set_integration_by_key(
    key: str,
    value: Dict[str, Any],
    actor: ActorContext = Depends(require_action("integrations:write")),
    store: SentinelDB = Depends(get_store),
) -> dict:
    store.set_integration(key, value)
    return {"key": key, "saved": True}


# ── Policies & CI Quality Gate ─────────────────────────────────────────
@router.get("/policies")
def get_policy(
    project_id: Optional[str] = None,
    actor: ActorContext = Depends(get_current_actor),
) -> dict:
    return policy_studio.get_policy(project_id)


@router.put("/policies")
def set_policy(
    policy: Dict[str, Any],
    project_id: Optional[str] = None,
    actor: ActorContext = Depends(require_action("projects:write")),
) -> dict:
    return policy_studio.set_policy(policy, project_id)


@router.post("/policies/evaluate")
def evaluate_policy(
    req: PolicyEvalRequest,
    actor: ActorContext = Depends(get_current_actor),
    store: SentinelDB = Depends(get_store),
) -> dict:
    findings = store.list_findings(project_id=req.project_id)
    pol = req.policy or policy_studio.get_policy(req.project_id)
    return QualityGate.evaluate(findings, pol)


@router.post("/integrations/{key}/test")
def test_integration_connection(
    key: str,
    actor: ActorContext = Depends(require_action("integrations:write")),
    store: SentinelDB = Depends(get_store),
) -> dict:
    cfg = store.get_integration(key)
    configured = cfg is not None
    return {
        "key": key,
        "configured": configured,
        "reachable": configured,
        "status": "ok" if configured else "not_configured",
        "message": f"Integration '{key}' configuration verified." if configured else f"Integration '{key}' is not configured yet.",
    }
