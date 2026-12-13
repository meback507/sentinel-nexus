"""Hardened JWT authentication (fail-closed) and password verification for Sentinel Nexus."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import time
from typing import Any, Dict, Optional

from fastapi import HTTPException, status

from nexus_core.settings import get_settings
from nexus_db.rls import ActorContext
from nexus_db.sqlite_store import SentinelDB
from nexus_db.sqlite_store import db as default_db
from nexus_db.sqlite_store import verify_password

_DEV_FALLBACK_SECRET = "nexus-dev-ephemeral-secret-not-for-prod"
_DEFAULT_JWT_EXP_MINUTES = 60 * 12


def _get_signing_secret() -> str:
    env_secret = os.environ.get("JWT_SECRET") or os.environ.get("SENTINEL_JWT_SECRET")
    if env_secret:
        return env_secret
    settings = get_settings()
    if settings.jwt_secret and settings.jwt_secret != "dev-insecure-change-in-production":
        return settings.jwt_secret
    if settings.app_env == "production":
        raise RuntimeError("JWT_SECRET must be set in production")
    return _DEV_FALLBACK_SECRET


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def _b64url_decode(segment: str) -> bytes:
    padding = "=" * ((4 - len(segment) % 4) % 4)
    return base64.urlsafe_b64decode(segment + padding)


def create_access_token(
    user: Dict[str, Any],
    *,
    expires_in_seconds: Optional[int] = None,
) -> str:
    """Issue an HS256-signed JWT with explicit `exp`, `iat`, `sub`, `role`, and `org_id`."""
    ttl = expires_in_seconds if expires_in_seconds is not None else (_DEFAULT_JWT_EXP_MINUTES * 60)
    now = int(time.time())
    header = {"alg": "HS256", "typ": "JWT"}
    payload = {
        "sub": str(user["id"]),
        "username": str(user["username"]),
        "email": str(user.get("email") or ""),
        "role": str(user.get("role") or "developer"),
        "org_id": str(user.get("org_id") or "org_default"),
        "iat": now,
        "exp": now + ttl,
    }
    h_b64 = _b64url_encode(json.dumps(header, separators=(",", ":")).encode("utf-8"))
    p_b64 = _b64url_encode(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
    signing_input = f"{h_b64}.{p_b64}".encode("ascii")
    sig = hmac.new(_get_signing_secret().encode("utf-8"), signing_input, hashlib.sha256).digest()
    return f"{h_b64}.{p_b64}.{_b64url_encode(sig)}"


def decode_and_verify_token(token: str) -> Dict[str, Any]:
    """Fail-closed JWT verification: rejects `alg=none`, empty signatures, tampered payloads, or expiry."""
    if not token or not isinstance(token, str):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Missing authentication token")

    parts = token.split(".")
    if len(parts) != 3:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Malformed bearer token")

    h_b64, p_b64, s_b64 = parts
    try:
        header = json.loads(_b64url_decode(h_b64).decode("utf-8"))
        payload = json.loads(_b64url_decode(p_b64).decode("utf-8"))
        provided_sig = _b64url_decode(s_b64)
    except Exception:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Corrupt bearer token")

    if header.get("alg") != "HS256":
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Unsupported JWT algorithm")

    signing_input = f"{h_b64}.{p_b64}".encode("ascii")
    expected_sig = hmac.new(_get_signing_secret().encode("utf-8"), signing_input, hashlib.sha256).digest()
    if not hmac.compare_digest(provided_sig, expected_sig):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid token signature")

    exp = payload.get("exp")
    if not isinstance(exp, (int, float)) or time.time() >= float(exp):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Authentication token expired")

    if not payload.get("sub") and not payload.get("username"):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Token missing principal claims")
    return payload


def authenticate_user(username: str, password: str, *, store: Optional[SentinelDB] = None) -> Dict[str, Any]:
    """Verify username & password against hashed DB credentials."""
    db = store or default_db
    user = db.get_user_by_username(username) or db.get_user_by_email(username)
    if not user or not verify_password(password, str(user.get("password_hash") or "")):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid username or password")
    return user


def payload_to_actor(payload: Dict[str, Any], *, store: Optional[SentinelDB] = None) -> ActorContext:
    """Resolve authoritative ActorContext from DB memberships (fail-closed if user removed)."""
    db = store or default_db
    uid = str(payload.get("sub") or "")
    user = db.get_user_by_id(uid) if uid else None
    if not user and payload.get("username"):
        user = db.get_user_by_username(str(payload["username"]))
    if not user:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="User session invalidated")
    assigned = tuple(user.get("assigned_projects") or db.get_user_assigned_projects(user["id"]))
    return ActorContext(
        user_id=str(user["id"]),
        username=str(user["username"]),
        email=str(user.get("email") or ""),
        role=str(user.get("role") or "developer"),
        org_id=str(user.get("org_id") or "org_default"),
        assigned_projects=assigned,
    )
