"""Authentication, OIDC hook, bootstrap, and user management endpoints (/api/v1/auth)."""

from __future__ import annotations

import base64
import hmac
import json
import os
import time
from typing import Any, Dict, List, Optional

import requests
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa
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
    sub: str = ""
    email: str = ""
    username: Optional[str] = None
    issuer: str = ""
    id_token: Optional[str] = None


def _b64url_decode(seg: str) -> bytes:
    pad = "=" * (-len(seg) % 4)
    return base64.urlsafe_b64decode((seg + pad).encode("ascii"))


def verify_oidc_id_token_jwks(
    id_token: str,
    *,
    expected_issuer: str,
    expected_audience: Optional[str] = None,
    jwks_dict: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Cryptographically verify an OIDC RS256 ID token against JWKS keys (RFC 7517 / OIDC Core)."""
    parts = (id_token or "").split(".")
    if len(parts) != 3:
        raise HTTPException(status_code=401, detail="Malformed OIDC ID token")
    header = json.loads(_b64url_decode(parts[0]).decode("utf-8"))
    claims = json.loads(_b64url_decode(parts[1]).decode("utf-8"))
    signature = _b64url_decode(parts[2])
    signing_input = f"{parts[0]}.{parts[1]}".encode("ascii")

    if header.get("alg") != "RS256":
        raise HTTPException(status_code=401, detail=f"Unsupported OIDC alg '{header.get('alg')}'; expected RS256")

    jwks = jwks_dict
    if not jwks and os.getenv("OIDC_JWKS_JSON"):
        jwks = json.loads(os.environ["OIDC_JWKS_JSON"])
    if not jwks:
        well_known = f"{expected_issuer.rstrip('/')}/.well-known/openid-configuration"
        try:
            wk = requests.get(well_known, timeout=4.0).json()
            jwks_uri = wk.get("jwks_uri")
            if jwks_uri:
                jwks = requests.get(jwks_uri, timeout=4.0).json()
        except Exception as exc:
            raise HTTPException(status_code=401, detail=f"Failed fetching OIDC JWKS: {exc}")

    keys = (jwks or {}).get("keys") or []
    kid = header.get("kid")
    matched = next((k for k in keys if (not kid or k.get("kid") == kid) and k.get("kty") == "RSA"), None)
    if not matched:
        raise HTTPException(status_code=401, detail="Matching RSA signing key not found in OIDC JWKS")

    n_int = int.from_bytes(_b64url_decode(matched["n"]), "big")
    e_int = int.from_bytes(_b64url_decode(matched["e"]), "big")
    pub_key = rsa.RSAPublicNumbers(e_int, n_int).public_key()
    try:
        pub_key.verify(signature, signing_input, padding.PKCS1v15(), hashes.SHA256())
    except Exception:
        raise HTTPException(status_code=401, detail="OIDC ID token cryptographic signature invalid")

    iss = str(claims.get("iss") or "").rstrip("/")
    if expected_issuer and iss != expected_issuer.rstrip("/"):
        raise HTTPException(status_code=401, detail="OIDC token issuer mismatch")
    if claims.get("exp") is not None and float(claims["exp"]) < time.time():
        raise HTTPException(status_code=401, detail="OIDC token expired")
    if expected_audience:
        aud = claims.get("aud")
        valid_aud = (aud == expected_audience) or (isinstance(aud, list) and expected_audience in aud)
        if not valid_aud:
            raise HTTPException(status_code=401, detail="OIDC token audience mismatch")
    return claims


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
    """Bind verified OIDC subject (with JWKS RS256 ID-token signature verification when supplied/required) to org user."""
    s = get_settings()
    if not s.oidc_issuer or (req.issuer and req.issuer.rstrip("/") != s.oidc_issuer.rstrip("/")):
        raise HTTPException(status_code=403, detail="OIDC SSO is not configured or issuer mismatch")

    require_jwt = os.getenv("OIDC_REQUIRE_ID_TOKEN", "false").lower() == "true"
    email = req.email
    sub = req.sub
    verified_jwks = False
    if req.id_token:
        claims = verify_oidc_id_token_jwks(
            req.id_token,
            expected_issuer=s.oidc_issuer,
            expected_audience=s.oidc_client_id or None,
        )
        email = str(claims.get("email") or email)
        sub = str(claims.get("sub") or sub)
        verified_jwks = True
    elif require_jwt:
        raise HTTPException(status_code=401, detail="Cryptographically signed OIDC id_token is required")

    if not email:
        raise HTTPException(status_code=400, detail="Verified email required from OIDC claims")

    user = store.get_user_by_email(email)
    if not user:
        import secrets as _secrets

        uname = req.username or email.split("@", 1)[0]
        user = store.create_user(
            username=uname,
            email=email,
            password=_secrets.token_urlsafe(24),
            role="developer",
        )
    token = create_access_token(user)
    store.append_audit_log(
        event_type="auth.oidc_login",
        user=user["username"],
        user_id=user["id"],
        org_id=user.get("org_id") or "org_default",
        details={"sub": sub, "jwks_verified": verified_jwks},
    )
    return {
        "access_token": token,
        "token_type": "bearer",
        "jwks_verified": verified_jwks,
        "user": {"id": user["id"], "username": user["username"], "role": user["role"]},
    }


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
