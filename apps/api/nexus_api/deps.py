"""FastAPI dependencies enforcing strict fail-closed authentication and AuthorizationPolicy."""

from __future__ import annotations

from typing import Callable

from fastapi import Depends, Header, HTTPException, Query, status

from nexus_api.security import decode_and_verify_token, payload_to_actor
from nexus_db.rls import ActorContext, AuthorizationPolicy
from nexus_db.sqlite_store import SentinelDB, db as default_db


def get_store() -> SentinelDB:
    return default_db


def get_current_actor(
    authorization: str | None = Header(default=None),
    x_api_key: str | None = Header(default=None, alias="X-API-Key"),
    token: str | None = Query(default=None),
    store: SentinelDB = Depends(get_store),
) -> ActorContext:
    """Extract and verify Bearer JWT, scoped `nxp_` API token, or SSE query token. Fail closed with 401."""
    raw_token: str | None = None
    if authorization and authorization.lower().startswith("bearer "):
        raw_token = authorization.split(" ", 1)[1].strip()
    elif x_api_key:
        raw_token = x_api_key.strip()
    elif token:
        raw_token = token.strip()

    if not raw_token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required",
            headers={"WWW-Authenticate": "Bearer"},
        )
    if raw_token.startswith("nxp_"):
        tok_ctx = store.authenticate_api_token(raw_token)
        if not tok_ctx:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid, expired, or revoked API token",
                headers={"WWW-Authenticate": "Bearer"},
            )
        return ActorContext(
            user_id=str(tok_ctx["user_id"]),
            username=str(tok_ctx["username"]),
            email=str(tok_ctx.get("email") or ""),
            role=str(tok_ctx["role"]),
            org_id=str(tok_ctx.get("org_id") or "org_default"),
            assigned_projects=tuple(tok_ctx.get("assigned_projects") or ()),
        )
    payload = decode_and_verify_token(raw_token)
    return payload_to_actor(payload, store=store)


def require_action(action: str) -> Callable[[ActorContext], ActorContext]:
    """Dependency verifying RBAC permission for the requested action."""

    def _checker(actor: ActorContext = Depends(get_current_actor)) -> ActorContext:
        if not AuthorizationPolicy.can_perform(actor, action):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Role '{actor.normalized_role}' is not permitted to perform '{action}'",
            )
        return actor

    return _checker


def assert_project_access(actor: ActorContext, project_id: str, store: SentinelDB) -> dict:
    proj = store.get_project_by_id(project_id)
    if not proj:
        raise HTTPException(status_code=404, detail="Project not found")
    if not AuthorizationPolicy.can_access_project(
        actor,
        project_id,
        project_org_id=str(proj.get("org_id") or "org_default"),
    ):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Access to project denied")
    return proj


def assert_finding_access(actor: ActorContext, finding_id: str, store: SentinelDB, *, action: str = "findings:read") -> dict:
    finding = store.get_finding_by_id(finding_id)
    if not finding:
        raise HTTPException(status_code=404, detail="Finding not found")
    if not AuthorizationPolicy.can_access_finding(actor, finding, action=action):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Access to finding denied")
    return finding
