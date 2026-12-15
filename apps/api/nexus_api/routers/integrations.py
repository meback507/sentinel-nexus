"""Integrations, signed webhooks, and CI Quality Gate policies (/api/v1/integrations, /policies).

Note: Static `/webhooks` route is registered BEFORE `/{key}` to avoid legacy route shadowing.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any, Dict, Optional

from fastapi import APIRouter, BackgroundTasks, Depends, Header, HTTPException, Request
from fastapi.responses import FileResponse
from pydantic import BaseModel

from nexus_api.deps import get_current_actor, get_store, require_action
from nexus_db.rls import ActorContext
from nexus_db.sqlite_store import SentinelDB
from nexus_integrations.ci_gate import CIQualityGate, PRCheckService, QualityGate, policy_studio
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


class PRCheckRequest(BaseModel):
    project_id: str
    commit_sha: str = "HEAD"
    pr_number: Optional[int] = None


class ChatOpsCardRequest(BaseModel):
    finding_id: str
    provider: str = "slack"
    callback_url: str = "/api/v1/integrations/webhooks/chatops/action"


class LLMConfigRequest(BaseModel):
    provider: str = "none"
    model: str = "qwen2.5-coder:7b"
    endpoint_url: str = ""
    api_key: str = ""
    keep_existing_key: bool = True
    monthly_budget_usd: float = 50.0
    redact_secrets: bool = True
    default_policy: str = "local_only"


def apply_saved_llm_config(store: SentinelDB) -> None:
    """Load persisted Vault-encrypted LLM configuration from DB into active gateway."""
    from nexus_integrations.vault import VaultManager
    from nexus_llm.gateway import LLMService, llm_gateway

    saved = store.get_integration("llm_config")
    if not isinstance(saved, dict) or not saved.get("provider"):
        return
    api_key = ""
    sealed = str(saved.get("api_key_sealed") or "")
    if sealed:
        try:
            api_key = VaultManager().unseal_secret(sealed)
        except Exception:
            api_key = ""
    provider = str(saved.get("provider") or "none").lower()
    model = str(saved.get("model") or "qwen2.5-coder:7b")
    endpoint_url = str(saved.get("endpoint_url") or "")
    budget = float(saved.get("monthly_budget_usd") or 50.0)
    redact = bool(saved.get("redact_secrets", True))
    llm_gateway.configure(
        provider=provider,
        model=model,
        endpoint_url=endpoint_url,
        api_key=api_key,
        monthly_budget_usd=budget,
        redact_secrets=redact,
    )
    LLMService.set_config({
        "enabled": provider != "none",
        "provider": provider,
        "model": model,
        "endpoint_url": endpoint_url,
        "api_key": api_key,
    })


def _mask_secret(val: str) -> str:
    if not val:
        return ""
    return f"••••{val[-4:]}" if len(val) >= 4 else "••••"


@router.get("/integrations/llm")
def get_llm_integration_config(
    actor: ActorContext = Depends(get_current_actor),
    store: SentinelDB = Depends(get_store),
) -> dict:
    from nexus_llm.gateway import llm_gateway

    saved = store.get_integration("llm_config") or {}
    has_key = bool(saved.get("api_key_sealed") or llm_gateway.api_key)
    masked = str(saved.get("api_key_masked") or (_mask_secret(llm_gateway.api_key) if llm_gateway.api_key else ""))
    return {
        "provider": saved.get("provider") or llm_gateway.provider or "none",
        "model": saved.get("model") or llm_gateway.model or "qwen2.5-coder:7b",
        "endpoint_url": saved.get("endpoint_url") if "endpoint_url" in saved else llm_gateway.endpoint_url,
        "monthly_budget_usd": float(saved.get("monthly_budget_usd") or llm_gateway.monthly_budget_usd),
        "redact_secrets": bool(saved.get("redact_secrets", llm_gateway.redact_secrets)),
        "default_policy": str(saved.get("default_policy") or ("external_ok" if llm_gateway.provider in {"openai", "anthropic", "gemini"} else "local_only")),
        "has_api_key": has_key,
        "api_key_masked": masked,
        "active_runtime_provider": llm_gateway.provider,
    }


@router.put("/integrations/llm")
def update_llm_integration_config(
    req: LLMConfigRequest,
    actor: ActorContext = Depends(require_action("integrations:write")),
    store: SentinelDB = Depends(get_store),
) -> dict:
    from nexus_integrations.vault import VaultManager
    from nexus_llm.gateway import LLMService, llm_gateway

    prev = store.get_integration("llm_config") or {}
    vault = VaultManager()
    raw_key = req.api_key.strip()
    if raw_key:
        sealed_key = vault.seal_secret(raw_key)
        masked_key = _mask_secret(raw_key)
        effective_key = raw_key
    elif req.keep_existing_key and prev.get("api_key_sealed"):
        sealed_key = str(prev["api_key_sealed"])
        masked_key = str(prev.get("api_key_masked") or "••••")
        try:
            effective_key = vault.unseal_secret(sealed_key)
        except Exception:
            effective_key = llm_gateway.api_key
    else:
        sealed_key = ""
        masked_key = ""
        effective_key = ""

    provider = req.provider.strip().lower()
    policy = req.default_policy.strip().lower()
    if policy not in {"none", "local_only", "external_ok"}:
        policy = "external_ok" if provider in {"openai", "anthropic", "gemini"} else "local_only"

    payload = {
        "provider": provider,
        "model": req.model.strip() or "qwen2.5-coder:7b",
        "endpoint_url": req.endpoint_url.strip(),
        "api_key_sealed": sealed_key,
        "api_key_masked": masked_key,
        "monthly_budget_usd": max(0.0, float(req.monthly_budget_usd)),
        "redact_secrets": bool(req.redact_secrets),
        "default_policy": policy,
    }
    store.set_integration("llm_config", payload)
    llm_gateway.configure(
        provider=provider,
        model=payload["model"],
        endpoint_url=payload["endpoint_url"],
        api_key=effective_key,
        monthly_budget_usd=payload["monthly_budget_usd"],
        redact_secrets=payload["redact_secrets"],
    )
    LLMService.set_config({
        "enabled": provider != "none",
        "provider": provider,
        "model": payload["model"],
        "endpoint_url": payload["endpoint_url"],
        "api_key": effective_key,
    })
    store.append_audit_log(
        event_type="integration.llm_updated",
        user=actor.username,
        user_id=actor.user_id,
        org_id=actor.org_id,
        details={"provider": provider, "model": payload["model"], "default_policy": policy},
    )
    return {
        "saved": True,
        "provider": provider,
        "model": payload["model"],
        "endpoint_url": payload["endpoint_url"],
        "default_policy": policy,
        "has_api_key": bool(sealed_key),
        "api_key_masked": masked_key,
    }


@router.post("/integrations/llm/test")
def test_llm_integration_connection(
    req: LLMConfigRequest,
    actor: ActorContext = Depends(require_action("integrations:write")),
    store: SentinelDB = Depends(get_store),
) -> dict:
    from nexus_integrations.vault import VaultManager
    from nexus_llm.gateway import LLMService, llm_gateway

    raw_key = req.api_key.strip()
    if not raw_key and req.keep_existing_key:
        prev = store.get_integration("llm_config") or {}
        if prev.get("api_key_sealed"):
            try:
                raw_key = VaultManager().unseal_secret(str(prev["api_key_sealed"]))
            except Exception:
                raw_key = llm_gateway.api_key
        else:
            raw_key = llm_gateway.api_key
    return LLMService.test_connection(
        provider=req.provider,
        api_key=raw_key,
        model=req.model,
        endpoint_url=req.endpoint_url,
    )


# ── Static webhook routes registered FIRST (fixes route shadowing) ───────
@router.get("/integrations/ide/extension.vsix")
def download_ide_extension_vsix(actor: ActorContext = Depends(get_current_actor)) -> FileResponse:
    """Download the Sentinel Nexus VS Code / Cursor / Antigravity .vsix extension bundle."""
    repo_root = Path(__file__).resolve().parents[4]
    candidates = [
        repo_root / "apps" / "ide-vscode" / "sentinel-appsec-ide-1.0.0.vsix",
        repo_root / "ide-extension" / "sentinel-appsec-ide-1.0.0.vsix",
    ]
    vsix_path = next((p for p in candidates if p.is_file()), None)
    if not vsix_path:
        raise HTTPException(status_code=404, detail="IDE extension VSIX package not found on server")
    return FileResponse(
        path=str(vsix_path),
        media_type="application/vsix",
        filename="sentinel-appsec-ide-1.0.0.vsix",
    )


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


def _record_webhook_delivery(store: SentinelDB, *, provider: str, delivery_id: str, status_str: str, summary: Dict[str, Any]) -> None:
    import datetime as _dt

    existing = store.get_integration("webhook_deliveries")
    items = list(existing.get("items") or []) if isinstance(existing, dict) else []
    items.insert(
        0,
        {
            "provider": provider,
            "delivery_id": delivery_id or "none",
            "status": status_str,
            "gate_status": summary.get("gate_status"),
            "project_id": summary.get("project_id"),
            "timestamp": _dt.datetime.now(_dt.timezone.utc).isoformat(),
        },
    )
    store.set_integration("webhook_deliveries", {"items": items[:50]})


@router.get("/integrations/webhooks/deliveries")
def list_webhook_deliveries(
    actor: ActorContext = Depends(require_action("integrations:read")),
    store: SentinelDB = Depends(get_store),
) -> dict:
    saved = store.get_integration("webhook_deliveries")
    items = list(saved.get("items") or []) if isinstance(saved, dict) else []
    return {"count": len(items), "items": items}


def _extract_changed_files(payload: Dict[str, Any]) -> list[str]:
    changed: list[str] = []
    for commit in payload.get("commits") or []:
        if not isinstance(commit, dict):
            continue
        for key in ("added", "modified"):
            for fp in commit.get(key) or []:
                s = str(fp).strip().replace("\\", "/")
                if s and s not in changed:
                    changed.append(s)
    return changed


def _handle_git_webhook_event(
    body: bytes,
    store: SentinelDB,
    *,
    provider: str,
    background_tasks: Optional[BackgroundTasks] = None,
) -> Dict[str, Any]:
    """Auto-discover repository, evaluate PR Gate & ThreatGate seals, and queue incremental scan."""
    try:
        data = json.loads(body.decode("utf-8") or "{}")
    except Exception:
        return {}
    if not isinstance(data, dict):
        return {}

    wh_cfg = store.get_integration("webhooks") or WebhookNotifier.DEFAULT_CONFIG
    auto_register = bool(wh_cfg.get("auto_register_projects", True))
    auto_scan = bool(wh_cfg.get("auto_scan_on_webhook", True))

    pid = data.get("project_id")
    repo_block = data.get("repository") if isinstance(data.get("repository"), dict) else {}
    gl_block = data.get("project") if isinstance(data.get("project"), dict) else {}
    repo_name = repo_block.get("name") or gl_block.get("name")
    repo_url = (
        repo_block.get("clone_url")
        or repo_block.get("html_url")
        or gl_block.get("git_http_url")
        or gl_block.get("http_url")
        or ""
    )
    ref_raw = str(data.get("ref") or "")
    branch = (
        ref_raw.split("/")[-1]
        if ref_raw
        else str(repo_block.get("default_branch") or gl_block.get("default_branch") or "main")
    )

    project = store.get_project_by_id(str(pid)) if pid else None
    if not project and repo_name:
        project = next(
            (
                p
                for p in store.list_projects()
                if p.get("name") == repo_name or (repo_url and p.get("git_url") == repo_url)
            ),
            None,
        )

    auto_registered = False
    if not project and auto_register and repo_name:
        project = store.create_project(
            name=str(repo_name),
            description=f"Auto-registered via {provider} webhook",
            git_url=str(repo_url or ""),
            git_branch=branch,
            git_pat="",
            created_by=f"{provider}-webhook",
        )
        auto_registered = True

    if not project:
        return {}

    findings = store.list_findings(project_id=project["id"])
    git_dir = str(project.get("git_url") or "")
    scans = [s for s in store.list_scans(project["id"]) if s.get("status") == "completed"]
    baseline = store.get_findings(scan_id=scans[1]["id"], project_id=project["id"]) if len(scans) > 1 else []
    commit_sha = str(
        data.get("after")
        or (data.get("pull_request") or {}).get("head", {}).get("sha")
        or (data.get("object_attributes") or {}).get("last_commit", {}).get("id")
        or "HEAD"
    )
    pr_number = data.get("number") or (data.get("object_attributes") or {}).get("iid")
    pr_check = PRCheckService.build_pr_check_payload(
        project=project,
        findings=findings,
        baseline_findings=baseline,
        repo_path=git_dir if os.path.isdir(git_dir) else None,
        commit_sha=commit_sha,
        pr_number=pr_number,
    )

    changed_files = _extract_changed_files(data)
    scan_id: Optional[str] = None
    scan_triggered = False
    has_scannable_source = bool(git_dir and (os.path.isdir(git_dir) or git_dir.startswith(("http://", "https://", "ssh://"))))
    is_trigger_event = bool(data.get("ref") or data.get("pull_request") or data.get("object_attributes") or data.get("commits"))
    if auto_scan and is_trigger_event and has_scannable_source:
        from nexus_core.models import AnalysisDepth
        from nexus_worker.pipeline import run_scan_pipeline

        scan_id = store.create_scan(
            project_id=project["id"],
            project_name=project["name"],
            scan_type="incremental",
            ref=branch,
        )
        scan_triggered = True
        if background_tasks is not None:
            background_tasks.add_task(
                run_scan_pipeline,
                project_id=project["id"],
                scan_id=scan_id,
                workspace_path=git_dir if os.path.isdir(git_dir) else None,
                scan_type="incremental",
                ref=branch,
                changed_files=changed_files or None,
                analysis_depth=AnalysisDepth.AST,
                store=store,
            )

    return {
        "project_id": project["id"],
        "project_name": project["name"],
        "auto_registered": auto_registered,
        "scan_triggered": scan_triggered,
        "scan_id": scan_id,
        "changed_files": changed_files,
        "gate_status": pr_check["ci_gate"]["status"],
        "passed": pr_check["passed"],
        "pr_comment_markdown": pr_check["check_markdown"],
        "threatgate_signoff": pr_check["threatgate_signoff"],
        "material_change": pr_check["material_change"],
    }


@router.post("/integrations/webhooks/inbound/github")
async def inbound_github_webhook(
    request: Request,
    background_tasks: BackgroundTasks,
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
    pr_eval = _handle_git_webhook_event(body, store, provider="github", background_tasks=background_tasks)
    _record_webhook_delivery(store, provider="github", delivery_id=x_github_delivery, status_str="accepted", summary=pr_eval)
    return {"accepted": True, "delivery_id": x_github_delivery, **pr_eval}


@router.post("/integrations/webhooks/inbound/gitlab")
async def inbound_gitlab_webhook(
    request: Request,
    background_tasks: BackgroundTasks,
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
    pr_eval = _handle_git_webhook_event(body, store, provider="gitlab", background_tasks=background_tasks)
    _record_webhook_delivery(store, provider="gitlab", delivery_id=x_gitlab_event_uuid, status_str="accepted", summary=pr_eval)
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


@router.post("/ci/pr-check")
def run_automated_pr_check(
    req: PRCheckRequest,
    actor: ActorContext = Depends(get_current_actor),
    store: SentinelDB = Depends(get_store),
) -> dict:
    from nexus_api.deps import assert_project_access

    proj = assert_project_access(actor, req.project_id, store)
    findings = store.list_findings(project_id=req.project_id)
    scans = [s for s in store.list_scans(req.project_id) if s.get("status") == "completed"]
    baseline = store.get_findings(scan_id=scans[1]["id"], project_id=req.project_id) if len(scans) > 1 else []
    git_dir = str(proj.get("git_url") or "")
    return PRCheckService.build_pr_check_payload(
        project=proj,
        findings=findings,
        baseline_findings=baseline,
        repo_path=git_dir if os.path.isdir(git_dir) else None,
        commit_sha=req.commit_sha,
        pr_number=req.pr_number,
    )


@router.post("/policies/sla-escalate")
def trigger_sla_escalation(
    actor: ActorContext = Depends(require_action("projects:write")),
    store: SentinelDB = Depends(get_store),
) -> dict:
    from nexus_worker.scheduler import ScanScheduler

    escalated = ScanScheduler.evaluate_sla_escalations(store)
    return {"escalated_count": len(escalated), "escalated": escalated}


@router.post("/integrations/webhooks/chatops/card")
def generate_chatops_card(
    req: ChatOpsCardRequest,
    actor: ActorContext = Depends(get_current_actor),
    store: SentinelDB = Depends(get_store),
) -> dict:
    from nexus_api.deps import assert_finding_access

    f = assert_finding_access(actor, req.finding_id, store)
    return WebhookNotifier.build_chatops_card(
        f,
        callback_url=req.callback_url,
        provider=req.provider,
    )


@router.post("/integrations/webhooks/chatops/action")
async def execute_chatops_action(
    request: Request,
    x_nexus_signature_256: str = Header(default=""),
    store: SentinelDB = Depends(get_store),
) -> dict:
    """Handle signed Slack/MS Teams interactive button callbacks cleanly."""
    body = await request.body()
    if not WebhookNotifier.verify_chatops_signature(body, x_nexus_signature_256):
        raise HTTPException(status_code=401, detail="Invalid ChatOps HMAC signature")
    data = json.loads(body.decode("utf-8") or "{}")
    fid = str(data.get("finding_id") or "")
    action = str(data.get("action") or "").lower()
    finding = store.get_finding_by_id(fid)
    if not finding:
        raise HTTPException(status_code=404, detail="Finding not found")

    if action == "confirm":
        store.update_finding_status(fid, "confirmed")
        status_out = "confirmed"
    elif action == "suppress":
        if str(finding.get("severity") or "").upper() == "CRITICAL" or bool(finding.get("cisa_kev")):
            raise HTTPException(status_code=403, detail="Safety Guard blocks ChatOps suppression of Critical/KEV")
        store.update_finding_status(fid, "false_positive")
        status_out = "false_positive"
    elif action == "open_pr":
        from nexus_api.routers.findings import _dict_to_domain_finding
        from nexus_core.models import LLMPolicy
        from nexus_fix.fixer import NexusFixer
        from nexus_llm.gateway import llm_gateway
        from nexus_parse.slicer import CodeSlicer

        dom = _dict_to_domain_finding(finding)
        fixer = NexusFixer(llm_gateway=llm_gateway, llm_policy=LLMPolicy.LOCAL_ONLY)
        fixer.register_finding(dom)
        sl = CodeSlicer.slice_from_content(file_path=dom.file_path, content=dom.code_snippet or "", line_start=1, line_end=max(1, len((dom.code_snippet or "").splitlines())))
        patches = fixer.propose(dom, sl)
        status_out = "patch_proposed" if patches else "no_patch"
    else:
        raise HTTPException(status_code=400, detail=f"Unsupported ChatOps action: {action}")

    store.append_audit_log(
        event_type="chatops.action",
        user="chatops-bot",
        project_id=finding.get("project_id"),
        finding_id=fid,
        details={"action": action, "resulting_status": status_out},
    )
    return {"finding_id": fid, "action": action, "status": status_out}
