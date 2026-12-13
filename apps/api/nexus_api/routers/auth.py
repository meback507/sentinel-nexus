"""Authentication, OIDC hook, bootstrap, and user management endpoints (/api/v1/auth)."""

from __future__ import annotations

import hmac
import os
from typing import List, Optional

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, Field

from nexus_api.deps import get_current_actor, get_store, require_action
from nexus_api.security import authenticate_user, create_access_token
from nexus_core.settings import get_settings
from nexus_db.rls import ActorContext
from nexus_db.sqlite_store import SentinelDB

router = APIRouter(prefix="/auth", tags=["auth"])


class LoginRequest(BaseModel):
    username: str
    password: str


class BootstrapAdminRequest(BaseModel):
    username: str = "admin"
    email: str = "admin@nexus.local"
    password: str = Field(min_length=8)
    bootstrap_token: str = ""


class CreateUserRequest(BaseModel):
    username: str
    email: str
    password: str = Field(min_length=8)
    role: str = "developer"
    assigned_projects: List[str] = Field(default_factory=list)


class UpdateUserRequest(BaseModel):
    role: Optional[str] = None
    password: Optional[str] = None
    email: Optional[str] = None
    assigned_projects: Optional[List[str]] = None


class OIDCCallbackRequest(BaseModel):
    sub: str
    email: str
    username: Optional[str] = None
    issuer: str = ""


@router.post("/login")
def login(req: LoginRequest, store: SentinelDB = Depends(get_store)) -> dict:
    user = authenticate_user(req.username, req.password, store=store)
    token = create_access_token(user)
    store.append_audit_log(
        event_type="auth.login",
        user=user["username"],
        user_id=user["id"],
        org_id=user.get("org_id") or "org_default",
        details={"role": user["role"]},
    )
    return {
        "access_token": token,
        "token_type": "bearer",
        "user": {
            "id": user["id"],
            "username": user["username"],
            "email": user["email"],
            "role": user["role"],
            "org_id": user.get("org_id") or "org_default",
            "assigned_projects": user.get("assigned_projects", []),
        },
    }


@router.post("/bootstrap", status_code=status.HTTP_201_CREATED)
def bootstrap_initial_admin(req: BootstrapAdminRequest, store: SentinelDB = Depends(get_store)) -> dict:
    """One-time initial admin creation guarded by LOCAL_ADMIN_BOOTSTRAP_TOKEN."""
    expected_token = os.environ.get("LOCAL_ADMIN_BOOTSTRAP_TOKEN", "")
    existing_users = store.list_users()
    if any(u.get("role") == "admin" for u in existing_users):
        raise HTTPException(status_code=409, detail="Admin already bootstrapped")
    if expected_token:
        if not hmac.compare_digest(req.bootstrap_token, expected_token):
            raise HTTPException(status_code=403, detail="Invalid bootstrap token")
    elif os.environ.get("APP_ENV", "dev").lower() == "production":
        raise HTTPException(status_code=403, detail="LOCAL_ADMIN_BOOTSTRAP_TOKEN required in production")

    created = store.bootstrap_admin(req.username, req.password, req.email)
    return {"status": "bootstrapped", "user": {k: v for k, v in created.items() if k != "password_hash"}}


@router.get("/me")
def get_me(actor: ActorContext = Depends(get_current_actor)) -> dict:
    return {
        "user_id": actor.user_id,
        "username": actor.username,
        "email": actor.email,
        "role": actor.normalized_role,
        "org_id": actor.org_id,
        "assigned_projects": list(actor.assigned_projects),
    }


@router.post("/token/refresh")
def refresh_access_token(
    actor: ActorContext = Depends(get_current_actor),
    store: SentinelDB = Depends(get_store),
) -> dict:
    user_rec = store.get_user_by_username(actor.username) or {
        "id": actor.user_id,
        "username": actor.username,
        "email": actor.email,
        "role": actor.normalized_role,
        "org_id": actor.org_id,
    }
    token = create_access_token(user_rec)
    store.append_audit_log(
        event_type="auth.token_refreshed",
        user=actor.username,
        user_id=actor.user_id,
        org_id=actor.org_id,
        details={"role": actor.normalized_role},
    )
    return {"access_token": token, "token_type": "bearer", "user": get_me(actor)}


@router.get("/oidc/config")
def get_oidc_config() -> dict:
    """Expose OIDC SSO discovery status without leaking client secrets."""
    s = get_settings()
    return {
        "enabled": bool(s.oidc_issuer and s.oidc_client_id),
        "issuer": s.oidc_issuer,
        "client_id": s.oidc_client_id,
    }


@router.post("/oidc/callback")
def oidc_callback_exchange(req: OIDCCallbackRequest, store: SentinelDB = Depends(get_store)) -> dict:
    """Bind verified OIDC subject to org user (auto-provisions least-privilege developer when configured)."""
    s = get_settings()
    if not s.oidc_issuer or (req.issuer and req.issuer.rstrip("/") != s.oidc_issuer.rstrip("/")):
        raise HTTPException(status_code=403, detail="OIDC SSO is not configured or issuer mismatch")
    user = store.get_user_by_email(req.email)
    if not user:
        import secrets as _secrets

        uname = req.username or req.email.split("@", 1)[0]
        user = store.create_user(
            username=uname,
            email=req.email,
            password=_secrets.token_urlsafe(24),
            role="developer",
        )
    token = create_access_token(user)
    return {"access_token": token, "token_type": "bearer", "user": {"id": user["id"], "username": user["username"], "role": user["role"]}}


@router.get("/users")
def list_users(
    actor: ActorContext = Depends(require_action("users:admin")),
    store: SentinelDB = Depends(get_store),
) -> list[dict]:
    return [u for u in store.list_users() if (u.get("org_id") or "org_default") == actor.org_id]


@router.post("/users", status_code=status.HTTP_201_CREATED)
def create_user(
    req: CreateUserRequest,
    actor: ActorContext = Depends(require_action("users:admin")),
    store: SentinelDB = Depends(get_store),
) -> dict:
    if store.get_user_by_username(req.username):
        raise HTTPException(status_code=409, detail="Username already exists")
    if store.get_user_by_email(req.email):
        raise HTTPException(status_code=409, detail="Email already registered")
    user = store.create_user(
        username=req.username,
        email=req.email,
        password=req.password,
        role=req.role,
        assigned_projects=req.assigned_projects,
        org_id=actor.org_id,
    )
    store.append_audit_log(
        event_type="auth.user_created",
        user=actor.username,
        user_id=actor.user_id,
        org_id=actor.org_id,
        details={"created_username": req.username, "role": req.role},
    )
    return user


@router.patch("/users/{user_id}")
def update_user(
    user_id: str,
    req: UpdateUserRequest,
    actor: ActorContext = Depends(require_action("users:admin")),
    store: SentinelDB = Depends(get_store),
) -> dict:
    updated = store.update_user(
        user_id=user_id,
        role=req.role,
        password=req.password,
        email=req.email,
        assigned_projects=req.assigned_projects,
    )
    if not updated:
        raise HTTPException(status_code=404, detail="User not found")
    return updated


@router.delete("/users/{user_id}")
def delete_user(
    user_id: str,
    actor: ActorContext = Depends(require_action("users:admin")),
    store: SentinelDB = Depends(get_store),
) -> dict:
    if user_id == actor.user_id:
        raise HTTPException(status_code=400, detail="Cannot delete yourself")
    if not store.delete_user(user_id):
        raise HTTPException(status_code=404, detail="User not found")
    return {"deleted": True, "user_id": user_id}
