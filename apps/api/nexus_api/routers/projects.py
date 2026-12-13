"""Project lifecycle, RBAC membership management, and scan triggering (/api/v1/projects)."""

from __future__ import annotations

from typing import List, Optional

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, status
from pydantic import BaseModel, Field

from nexus_api.deps import assert_project_access, get_current_actor, get_store, require_action
from nexus_core.models import AnalysisDepth
from nexus_db.rls import ActorContext, AuthorizationPolicy
from nexus_db.sqlite_store import SentinelDB
from nexus_integrations.vault import VaultManager
from nexus_worker.pipeline import run_scan_pipeline

router = APIRouter(prefix="/projects", tags=["projects"])


class CreateProjectRequest(BaseModel):
    name: str
    description: str = ""
    git_url: str = ""
    git_branch: str = "main"
    git_pat: str = ""
    llm_policy: str = "redacted"
    criticality: float = 1.0
    exposure: str = "internal"
    assigned_users: List[str] = Field(default_factory=list)


class TriggerScanRequest(BaseModel):
    scan_type: str = "full"
    workspace_path: Optional[str] = None
    ref: Optional[str] = None
    base_sha: Optional[str] = None
    changed_files: Optional[List[str]] = None
    depth: str = "standard"
    async_exec: bool = False


class UpdateProjectRequest(BaseModel):
    name: Optional[str] = None
    description: Optional[str] = None
    git_url: Optional[str] = None
    git_branch: Optional[str] = None
    criticality: Optional[float] = None
    exposure: Optional[str] = None
    llm_policy: Optional[str] = None


class CreateMemoryRequest(BaseModel):
    kind: str = "sanitizer"
    pattern_key: str
    verdict_summary: str


class AssignMembersRequest(BaseModel):
    user_ids: List[str]


@router.get("")
def list_projects(
    actor: ActorContext = Depends(get_current_actor),
    store: SentinelDB = Depends(get_store),
) -> list[dict]:
    return AuthorizationPolicy.filter_projects(actor, store.list_projects())


@router.post("", status_code=status.HTTP_201_CREATED)
def create_project(
    req: CreateProjectRequest,
    actor: ActorContext = Depends(require_action("projects:write")),
    store: SentinelDB = Depends(get_store),
) -> dict:
    sealed_pat = VaultManager().seal_secret(req.git_pat) if req.git_pat else ""
    proj = store.create_project(
        name=req.name,
        description=req.description,
        git_url=req.git_url,
        git_branch=req.git_branch,
        git_pat=sealed_pat,
        created_by=actor.username,
        assigned_users=req.assigned_users,
        org_id=actor.org_id,
        llm_policy=req.llm_policy,
        criticality=req.criticality,
        exposure=req.exposure,
    )
    store.append_audit_log(
        event_type="project.created",
        user=actor.username,
        user_id=actor.user_id,
        org_id=actor.org_id,
        project_id=proj["id"],
        details={"name": req.name, "llm_policy": req.llm_policy},
    )
    return proj


@router.get("/{project_id}")
def get_project(
    project_id: str,
    actor: ActorContext = Depends(get_current_actor),
    store: SentinelDB = Depends(get_store),
) -> dict:
    proj = assert_project_access(actor, project_id, store)
    proj = dict(proj)
    proj.pop("git_pat", None)
    return proj


@router.patch("/{project_id}")
def patch_project(
    project_id: str,
    req: UpdateProjectRequest,
    actor: ActorContext = Depends(require_action("projects:write")),
    store: SentinelDB = Depends(get_store),
) -> dict:
    assert_project_access(actor, project_id, store)
    updated = store.update_project(project_id, req.model_dump(exclude_none=True))
    if not updated:
        raise HTTPException(status_code=404, detail="Project not found")
    updated = dict(updated)
    updated.pop("git_pat", None)
    return updated


@router.delete("/{project_id}/purge")
def purge_project(
    project_id: str,
    actor: ActorContext = Depends(require_action("projects:write")),
    store: SentinelDB = Depends(get_store),
) -> dict:
    assert_project_access(actor, project_id, store)
    counts = store.purge_project_data(project_id)
    store.append_audit_log(
        event_type="project.purged",
        user=actor.username,
        user_id=actor.user_id,
        org_id=actor.org_id,
        project_id=project_id,
        details=counts,
    )
    return {"purged": True, "project_id": project_id, "deleted_counts": counts}


@router.get("/{project_id}/memories")
def list_project_memories(
    project_id: str,
    actor: ActorContext = Depends(get_current_actor),
    store: SentinelDB = Depends(get_store),
) -> dict:
    assert_project_access(actor, project_id, store)
    return {"project_id": project_id, "items": store.list_project_memories(project_id, limit=100)}


@router.post("/{project_id}/memories", status_code=status.HTTP_201_CREATED)
def upsert_project_memory(
    project_id: str,
    req: CreateMemoryRequest,
    actor: ActorContext = Depends(require_action("findings:triage")),
    store: SentinelDB = Depends(get_store),
) -> dict:
    assert_project_access(actor, project_id, store)
    return store.upsert_project_memory(
        project_id=project_id,
        kind=req.kind,
        pattern_key=req.pattern_key,
        verdict_summary=req.verdict_summary,
    )


@router.delete("/{project_id}/memories/{memory_id}")
def remove_project_memory(
    project_id: str,
    memory_id: str,
    actor: ActorContext = Depends(require_action("projects:write")),
    store: SentinelDB = Depends(get_store),
) -> dict:
    assert_project_access(actor, project_id, store)
    if not store.delete_project_memory(project_id, memory_id):
        raise HTTPException(status_code=404, detail="Memory entry not found")
    return {"deleted": True, "memory_id": memory_id}


@router.get("/{project_id}/sbom")
def get_project_sbom_by_format(
    project_id: str,
    format: str = "cyclonedx",
    actor: ActorContext = Depends(get_current_actor),
    store: SentinelDB = Depends(get_store),
) -> dict:
    from nexus_reports.sbom import sbom_generator

    proj = assert_project_access(actor, project_id, store)
    findings = store.list_findings(project_id=project_id)
    sca = [f for f in findings if str(f.get("type") or "").lower() == "sca" or f.get("package_name")]
    components = [
        {
            "name": f.get("package_name"),
            "version": f.get("installed_version") or "unknown",
            "ecosystem": f.get("language") or "pypi",
            "license": f.get("license") or "MIT",
            "direct": True,
        }
        for f in sca
        if f.get("package_name")
    ] or None
    pname = str(proj.get("name") or project_id)
    fmt = (format or "cyclonedx").strip().lower()
    if fmt == "spdx":
        return sbom_generator.generate_spdx(project_name=pname, components=components, findings=sca)
    if fmt == "openvex":
        return sbom_generator.generate_openvex(project_name=pname, findings=sca)
    return sbom_generator.generate_cyclonedx(project_name=pname, components=components, findings=sca)


@router.get("/{project_id}/dependencies/tree")
def get_project_dependency_tree(
    project_id: str,
    actor: ActorContext = Depends(get_current_actor),
    store: SentinelDB = Depends(get_store),
) -> dict:
    proj = assert_project_access(actor, project_id, store)
    findings = store.list_findings(project_id=project_id)
    pkgs: dict[str, dict] = {}
    for f in findings:
        pkg = f.get("package_name")
        if not pkg:
            continue
        key = f"{pkg}@{f.get('installed_version') or 'unknown'}"
        node = pkgs.setdefault(
            key,
            {
                "name": pkg,
                "version": f.get("installed_version") or "unknown",
                "fixed_version": f.get("fixed_version"),
                "ecosystem": f.get("language") or "pypi",
                "license": f.get("license") or "MIT",
                "direct": True,
                "vulnerabilities": [],
                "children": [],
            },
        )
        node["vulnerabilities"].append(
            {
                "finding_id": f.get("id"),
                "cve": f.get("cve_id"),
                "severity": f.get("severity"),
                "reachability": f.get("reachability_status") or "UNKNOWN",
            }
        )
    return {
        "project_id": project_id,
        "root": proj.get("name", project_id),
        "total_packages": len(pkgs),
        "tree": list(pkgs.values()),
    }


@router.delete("/{project_id}")
def delete_project(
    project_id: str,
    actor: ActorContext = Depends(require_action("projects:write")),
    store: SentinelDB = Depends(get_store),
) -> dict:
    assert_project_access(actor, project_id, store)
    if not store.delete_project(project_id):
        raise HTTPException(status_code=404, detail="Project not found")
    store.append_audit_log(
        event_type="project.deleted",
        user=actor.username,
        user_id=actor.user_id,
        org_id=actor.org_id,
        project_id=project_id,
        details={},
    )
    return {"deleted": True, "project_id": project_id}


@router.put("/{project_id}/members")
def set_project_members(
    project_id: str,
    req: AssignMembersRequest,
    actor: ActorContext = Depends(require_action("projects:write")),
    store: SentinelDB = Depends(get_store),
) -> dict:
    assert_project_access(actor, project_id, store)
    store.set_project_members(project_id, req.user_ids)
    return {"project_id": project_id, "members": store.get_project_members(project_id)}


@router.get("/{project_id}/scans")
def list_project_scans(
    project_id: str,
    actor: ActorContext = Depends(get_current_actor),
    store: SentinelDB = Depends(get_store),
) -> list[dict]:
    assert_project_access(actor, project_id, store)
    return store.list_scans(project_id=project_id)


@router.post("/{project_id}/scans", status_code=status.HTTP_202_ACCEPTED)
def trigger_project_scan(
    project_id: str,
    req: TriggerScanRequest,
    background_tasks: BackgroundTasks,
    actor: ActorContext = Depends(require_action("scans:trigger")),
    store: SentinelDB = Depends(get_store),
) -> dict:
    proj = assert_project_access(actor, project_id, store)
    scan_id = store.create_scan(
        project_id=project_id,
        project_name=proj["name"],
        scan_type=req.scan_type,
        ref=req.ref or proj.get("git_branch") or "main",
    )
    try:
        depth_enum = AnalysisDepth(req.depth.lower())
    except ValueError:
        depth_enum = AnalysisDepth.AST

    if req.async_exec:
        background_tasks.add_task(
            run_scan_pipeline,
            project_id=project_id,
            scan_id=scan_id,
            workspace_path=req.workspace_path,
            scan_type=req.scan_type,
            ref=req.ref,
            base_sha=req.base_sha,
            changed_files=req.changed_files,
            analysis_depth=depth_enum,
            store=store,
        )
        return {"scan_id": scan_id, "project_id": project_id, "status": "queued"}

    res = run_scan_pipeline(
        project_id=project_id,
        scan_id=scan_id,
        workspace_path=req.workspace_path,
        scan_type=req.scan_type,
        ref=req.ref,
        base_sha=req.base_sha,
        changed_files=req.changed_files,
        analysis_depth=depth_enum,
        store=store,
    )
    return {
        "scan_id": res.scan_id,
        "project_id": res.project_id,
        "status": res.status,
        "total_findings": res.total_findings,
        "variants_discovered": res.variants_discovered,
        "triaged_count": res.triaged_count,
        "patches_proposed": res.patches_proposed,
        "gate_result": res.gate_result,
        "stage_timings_ms": res.stage_timings_ms,
        "error_message": res.error_message,
    }
