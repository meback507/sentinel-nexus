"""Backward-compatibility shim for hardened JWT & RBAC security (fail-closed, zero admin fallback)."""

from fastapi import Depends

import backend  # noqa: F401 - ensures monorepo packages on sys.path
from nexus_api.deps import get_current_actor, require_action
from nexus_api.security import authenticate_user, create_access_token, decode_and_verify_token
from nexus_db.rls import ActorContext

decode_token = decode_and_verify_token


def get_current_user(actor: ActorContext = Depends(get_current_actor)) -> dict:
    return {
        "id": actor.user_id,
        "username": actor.username,
        "email": actor.email,
        "role": actor.normalized_role,
        "org_id": actor.org_id,
        "assigned_projects": list(actor.assigned_projects),
    }


def require_admin(actor: ActorContext = Depends(require_action("users:admin"))) -> dict:
    return get_current_user(actor)


__all__ = [
    "authenticate_user",
    "create_access_token",
    "decode_and_verify_token",
    "decode_token",
    "get_current_user",
    "require_admin",
]
