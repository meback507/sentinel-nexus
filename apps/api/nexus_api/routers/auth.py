"""Authentication, OIDC hook, bootstrap, and user management endpoints (/api/v1/auth)."""

from __future__ import annotations

import base64
import datetime as dt
import hashlib
import hmac
import json
import os
import secrets
import struct
import time
import xml.etree.ElementTree as ET
from typing import Any, Dict, List, Optional

import requests
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa
from fastapi import APIRouter, Depends, Header, HTTPException, status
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
    totp_code: Optional[str] = None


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


class CreateApiTokenRequest(BaseModel):
    name: str
    role: Optional[str] = None
    scoped_projects: List[str] = Field(default_factory=list)
    expires_days: int = Field(default=90, ge=1, le=365)


class MFAVerifyRequest(BaseModel):
    code: str


class SAMLCallbackRequest(BaseModel):
    saml_response: str
    signature_hmac_hex: Optional[str] = None
    relay_state: Optional[str] = None


class SAMLMetadataImportRequest(BaseModel):
    metadata_xml: Optional[str] = None
    metadata_url: Optional[str] = None


def parse_saml_idp_metadata(xml_text: str) -> Dict[str, Any]:
    """Safely parse SAML 2.0 IdP XML metadata (EntityID, SingleSignOnService URL, X.509 cert PEM)."""
    raw = (xml_text or "").strip()
    if not raw:
        raise HTTPException(status_code=400, detail="Empty SAML IdP metadata XML")
    upper = raw.upper()
    if "<!DOCTYPE" in upper or "<!ENTITY" in upper:
        raise HTTPException(status_code=400, detail="Rejected unsafe SAML metadata containing DTD/ENTITY")
    try:
        root = ET.fromstring(raw)
    except ET.ParseError as exc:
        raise HTTPException(status_code=400, detail=f"Malformed SAML metadata XML: {exc}")

    entity_id = str(root.attrib.get("entityID") or "").strip()
    if not entity_id:
        desc = next((el for el in root.iter() if el.tag.endswith("EntityDescriptor") and el.attrib.get("entityID")), None)
        entity_id = str(desc.attrib.get("entityID") or "").strip() if desc is not None else ""

    sso_post = ""
    sso_any = ""
    for el in root.iter():
        if el.tag.endswith("SingleSignOnService"):
            loc = str(el.attrib.get("Location") or "").strip()
            binding = str(el.attrib.get("Binding") or "").lower()
            if loc:
                if not sso_any:
                    sso_any = loc
                if "http-post" in binding and not sso_post:
                    sso_post = loc
    sso_url = sso_post or sso_any

    cert_pem = ""
    cert_el = next((el for el in root.iter() if el.tag.endswith("X509Certificate") and (el.text or "").strip()), None)
    if cert_el is not None:
        b64 = "".join((cert_el.text or "").split())
        lines = [b64[i:i + 64] for i in range(0, len(b64), 64)]
        cand_pem = "-----BEGIN CERTIFICATE-----\n" + "\n".join(lines) + "\n-----END CERTIFICATE-----"
        try:
            x509.load_pem_x509_certificate(cand_pem.encode("utf-8"))
        except Exception as exc:
            raise HTTPException(status_code=400, detail=f"Invalid X.509 certificate in SAML metadata: {exc}")
        cert_pem = cand_pem

    if not entity_id:
        raise HTTPException(status_code=400, detail="SAML metadata missing EntityDescriptor entityID")

    return {
        "entity_id": entity_id,
        "sso_url": sso_url,
        "cert_pem": cert_pem,
        "has_cert": bool(cert_pem),
    }


def generate_totp_secret() -> str:
    return base64.b32encode(secrets.token_bytes(20)).decode("ascii").rstrip("=")


def compute_totp_code(secret_b32: str, *, for_time: Optional[float] = None, step: int = 30) -> str:
    norm = secret_b32.strip().upper().replace(" ", "")
    pad = "=" * (-len(norm) % 8)
    key = base64.b32decode(norm + pad, casefold=True)
    counter = int((for_time if for_time is not None else time.time()) // step)
    msg = struct.pack(">Q", counter)
    digest = hmac.new(key, msg, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code_int = (struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF) % 1_000_000
    return f"{code_int:06d}"


def verify_totp_code(secret_b32: str, code: str, *, window: int = 1) -> bool:
    clean = (code or "").strip()
    if not clean.isdigit() or len(clean) != 6 or not secret_b32:
        return False
    now = time.time()
    for offset in range(-window, window + 1):
        expected = compute_totp_code(secret_b32, for_time=now + (offset * 30))
        if hmac.compare_digest(clean, expected):
            return True
    return False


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
    mfa = store.get_user_mfa(str(user["id"]))
    if mfa["mfa_enabled"]:
        if not req.totp_code or not verify_totp_code(mfa["mfa_secret"], req.totp_code):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Valid 6-digit TOTP MFA code required",
            )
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


_ROLE_RANK = {"auditor": 1, "developer": 2, "secops": 3, "admin": 4}


@router.get("/tokens")
def list_api_tokens(
    actor: ActorContext = Depends(get_current_actor),
    store: SentinelDB = Depends(get_store),
) -> list[dict]:
    if actor.normalized_role == "admin":
        return store.list_api_tokens(org_id=actor.org_id)
    return store.list_api_tokens(user_id=actor.user_id, org_id=actor.org_id)


@router.post("/tokens", status_code=status.HTTP_201_CREATED)
def issue_api_token(
    req: CreateApiTokenRequest,
    actor: ActorContext = Depends(get_current_actor),
    store: SentinelDB = Depends(get_store),
) -> dict:
    target_role = (req.role or actor.normalized_role).strip().lower()
    if target_role not in _ROLE_RANK or _ROLE_RANK[target_role] > _ROLE_RANK.get(actor.normalized_role, 1):
        raise HTTPException(status_code=403, detail="Cannot issue an API token with higher privileges than caller")
    created = store.create_api_token(
        user_id=actor.user_id,
        name=req.name,
        role=target_role,
        org_id=actor.org_id,
        scoped_projects=req.scoped_projects,
        expires_days=req.expires_days,
    )
    store.append_audit_log(
        event_type="auth.api_token_created",
        user=actor.username,
        user_id=actor.user_id,
        org_id=actor.org_id,
        details={"token_id": created["id"], "role": target_role, "scoped_projects": created["scoped_projects"]},
    )
    return created


@router.delete("/tokens/{token_id}")
def revoke_api_token(
    token_id: str,
    actor: ActorContext = Depends(get_current_actor),
    store: SentinelDB = Depends(get_store),
) -> dict:
    uid_filter = None if actor.normalized_role == "admin" else actor.user_id
    ok = store.revoke_api_token(token_id, user_id=uid_filter, org_id=actor.org_id)
    if not ok:
        raise HTTPException(status_code=404, detail="API token not found or already revoked")
    store.append_audit_log(
        event_type="auth.api_token_revoked",
        user=actor.username,
        user_id=actor.user_id,
        org_id=actor.org_id,
        details={"token_id": token_id},
    )
    return {"revoked": True, "token_id": token_id}


@router.get("/mfa/status")
def get_mfa_status(
    actor: ActorContext = Depends(get_current_actor),
    store: SentinelDB = Depends(get_store),
) -> dict:
    mfa = store.get_user_mfa(actor.user_id)
    return {"mfa_enabled": mfa["mfa_enabled"], "username": actor.username}


@router.post("/mfa/enroll")
def enroll_totp_mfa(
    actor: ActorContext = Depends(get_current_actor),
    store: SentinelDB = Depends(get_store),
) -> dict:
    secret = generate_totp_secret()
    store.set_user_mfa(actor.user_id, secret, enabled=False)
    uri = f"otpauth://totp/SentinelNexus:{actor.username}?secret={secret}&issuer=SentinelNexus"
    return {"secret": secret, "otpauth_uri": uri, "mfa_enabled": False}


@router.post("/mfa/verify")
def verify_and_activate_mfa(
    req: MFAVerifyRequest,
    actor: ActorContext = Depends(get_current_actor),
    store: SentinelDB = Depends(get_store),
) -> dict:
    mfa = store.get_user_mfa(actor.user_id)
    if not mfa["mfa_secret"] or not verify_totp_code(mfa["mfa_secret"], req.code):
        raise HTTPException(status_code=400, detail="Invalid TOTP verification code")
    store.set_user_mfa(actor.user_id, mfa["mfa_secret"], enabled=True)
    store.append_audit_log(
        event_type="auth.mfa_enabled",
        user=actor.username,
        user_id=actor.user_id,
        org_id=actor.org_id,
        details={"method": "totp"},
    )
    return {"mfa_enabled": True}


@router.delete("/mfa")
def disable_mfa(
    req: MFAVerifyRequest,
    actor: ActorContext = Depends(get_current_actor),
    store: SentinelDB = Depends(get_store),
) -> dict:
    mfa = store.get_user_mfa(actor.user_id)
    if mfa["mfa_enabled"] and not verify_totp_code(mfa["mfa_secret"], req.code):
        raise HTTPException(status_code=403, detail="Valid TOTP code required to disable MFA")
    store.set_user_mfa(actor.user_id, "", enabled=False)
    return {"mfa_enabled": False}


@router.get("/saml/config")
def get_saml_config(store: SentinelDB = Depends(get_store)) -> dict:
    saved = store.get_integration("saml_idp") or {}
    issuer = os.getenv("SAML_IDP_ISSUER", "").strip() or str(saved.get("entity_id") or "")
    sso_url = str(saved.get("sso_url") or os.getenv("SAML_SSO_URL", "")).strip()
    cert_pem = os.getenv("SAML_IDP_CERT_PEM", "").strip() or str(saved.get("cert_pem") or "")
    allow_unsigned = os.getenv("SAML_ALLOW_UNSIGNED_DEV", "false").lower() == "true"
    return {
        "enabled": bool(issuer and (cert_pem or os.getenv("SAML_IDP_SHARED_SECRET") or allow_unsigned)),
        "issuer": issuer,
        "sso_url": sso_url,
        "has_cert": bool(cert_pem),
        "allow_unsigned_dev": allow_unsigned,
    }


@router.post("/saml/metadata")
def import_saml_metadata(
    req: SAMLMetadataImportRequest,
    actor: ActorContext = Depends(require_action("users:admin")),
    store: SentinelDB = Depends(get_store),
) -> dict:
    xml_body = (req.metadata_xml or "").strip()
    if not xml_body and req.metadata_url:
        from nexus_integrations.webhooks import validate_webhook_url

        try:
            validate_webhook_url(req.metadata_url.strip())
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))
        try:
            resp = requests.get(req.metadata_url.strip(), timeout=5.0)
            resp.raise_for_status()
            xml_body = resp.text
        except Exception as exc:
            raise HTTPException(status_code=502, detail=f"Failed to fetch SAML metadata URL: {exc}")

    parsed = parse_saml_idp_metadata(xml_body)
    store.set_integration(
        "saml_idp",
        {
            "entity_id": parsed["entity_id"],
            "sso_url": parsed["sso_url"],
            "cert_pem": parsed["cert_pem"],
            "imported_by": actor.username,
            "imported_at": dt.datetime.now(dt.timezone.utc).isoformat(),
        },
    )
    store.append_audit_log(
        event_type="auth.saml_metadata_imported",
        user=actor.username,
        user_id=actor.user_id,
        org_id=actor.org_id,
        details={"entity_id": parsed["entity_id"], "sso_url": parsed["sso_url"], "has_cert": parsed["has_cert"]},
    )
    return {"imported": True, **parsed}


@router.post("/saml/callback")
def saml_sso_callback(req: SAMLCallbackRequest, store: SentinelDB = Depends(get_store)) -> dict:
    """Parse and verify a SAML 2.0 assertion (XXE-hardened + HMAC/X.509/Issuer/NotOnOrAfter checks)."""
    try:
        raw_xml = base64.b64decode(req.saml_response.encode("ascii"), validate=True).decode("utf-8")
    except Exception:
        raise HTTPException(status_code=400, detail="Invalid base64 SAMLResponse")

    upper_xml = raw_xml.upper()
    if "<!DOCTYPE" in upper_xml or "<!ENTITY" in upper_xml:
        raise HTTPException(status_code=400, detail="Rejected unsafe SAML XML containing DTD/ENTITY declarations")

    saved_saml = store.get_integration("saml_idp") or {}
    shared_secret = os.getenv("SAML_IDP_SHARED_SECRET", "").strip()
    idp_cert_pem = os.getenv("SAML_IDP_CERT_PEM", "").strip() or str(saved_saml.get("cert_pem") or "").strip()
    allow_unsigned = os.getenv("SAML_ALLOW_UNSIGNED_DEV", "false").lower() == "true"
    verified = False

    if shared_secret and req.signature_hmac_hex:
        expected = hmac.new(shared_secret.encode("utf-8"), raw_xml.encode("utf-8"), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(req.signature_hmac_hex.lower(), expected.lower()):
            raise HTTPException(status_code=401, detail="SAML assertion HMAC signature invalid")
        verified = True

    try:
        root = ET.fromstring(raw_xml)
    except ET.ParseError as exc:
        raise HTTPException(status_code=400, detail=f"Malformed SAML XML: {exc}")

    # Optional XML Signature X.509 RSA-SHA256 verification against pinned PEM cert when supplied
    if not verified and idp_cert_pem:
        sig_val_el = next((el for el in root.iter() if el.tag.endswith("SignatureValue") and (el.text or "").strip()), None)
        if sig_val_el is not None:
            cert_obj = x509.load_pem_x509_certificate(idp_cert_pem.encode("utf-8"))
            signed_info_el = next((el for el in root.iter() if el.tag.endswith("SignedInfo")), None)
            if signed_info_el is not None:
                try:
                    cert_obj.public_key().verify(
                        base64.b64decode(sig_val_el.text.strip()),
                        ET.tostring(signed_info_el, encoding="utf-8"),
                        padding.PKCS1v15(),
                        hashes.SHA256(),
                    )
                    verified = True
                except Exception:
                    raise HTTPException(status_code=401, detail="SAML X.509 RSA signature verification failed")

    if not verified and not allow_unsigned:
        raise HTTPException(status_code=401, detail="Cryptographically verified SAML assertion required")

    expected_issuer = os.getenv("SAML_IDP_ISSUER", "").strip() or str(saved_saml.get("entity_id") or "").strip()
    issuer_el = next((el for el in root.iter() if el.tag.endswith("Issuer") and (el.text or "").strip()), None)
    issuer_val = (issuer_el.text or "").strip() if issuer_el is not None else ""
    if expected_issuer and issuer_val != expected_issuer:
        raise HTTPException(status_code=401, detail="SAML Issuer mismatch")

    cond_el = next((el for el in root.iter() if el.tag.endswith("Conditions")), None)
    if cond_el is not None and cond_el.attrib.get("NotOnOrAfter"):
        try:
            exp_dt = dt.datetime.fromisoformat(cond_el.attrib["NotOnOrAfter"].replace("Z", "+00:00"))
            if exp_dt.tzinfo is None:
                exp_dt = exp_dt.replace(tzinfo=dt.timezone.utc)
            if dt.datetime.now(dt.timezone.utc) >= exp_dt:
                raise HTTPException(status_code=401, detail="SAML assertion expired (NotOnOrAfter)")
        except HTTPException:
            raise
        except Exception:
            pass

    name_el = next((el for el in root.iter() if el.tag.endswith("NameID") and (el.text or "").strip()), None)
    email = (name_el.text or "").strip() if name_el is not None else ""
    if "@" not in email:
        for attr in root.iter():
            if attr.tag.endswith("Attribute") and attr.attrib.get("Name", "").lower() in {"email", "mail"}:
                val_el = next((v for v in attr.iter() if v.tag.endswith("AttributeValue") and (v.text or "").strip()), None)
                if val_el is not None:
                    email = val_el.text.strip()
                    break
    if not email:
        raise HTTPException(status_code=400, detail="SAML assertion missing NameID/email")

    user = store.get_user_by_email(email)
    if not user:
        user = store.create_user(
            username=email.split("@", 1)[0],
            email=email,
            password=secrets.token_urlsafe(24),
            role="developer",
        )
    token = create_access_token(user)
    store.append_audit_log(
        event_type="auth.saml_login",
        user=user["username"],
        user_id=user["id"],
        org_id=user.get("org_id") or "org_default",
        details={"issuer": issuer_val, "verified": verified},
    )
    return {"access_token": token, "token_type": "bearer", "saml_verified": verified, "user": {"id": user["id"], "username": user["username"], "role": user["role"]}}


# ── WebAuthn / FIDO2 Hardware Passkeys & SCIM 2.0 Group Sync (Wave 6) ────
_WEBAUTHN_CHALLENGES: Dict[str, Dict[str, Any]] = {}


def _b64u_enc(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _b64u_dec(text: str) -> bytes:
    pad = "=" * (-len(text) % 4)
    return base64.urlsafe_b64decode((text + pad).encode("ascii"))


def _verify_webauthn_signature(public_key_pem: str, signed_payload: bytes, signature: bytes) -> bool:
    pub = serialization.load_pem_public_key(public_key_pem.encode("utf-8"))
    try:
        if isinstance(pub, ec.EllipticCurvePublicKey):
            pub.verify(signature, signed_payload, ec.ECDSA(hashes.SHA256()))
            return True
        if isinstance(pub, ed25519.Ed25519PublicKey):
            pub.verify(signature, signed_payload)
            return True
        if isinstance(pub, rsa.RSAPublicKey):
            pub.verify(signature, signed_payload, padding.PKCS1v15(), hashes.SHA256())
            return True
    except Exception:
        return False
    return False


class PasskeyRegisterBeginRequest(BaseModel):
    label: str = "Hardware Security Key"


class PasskeyRegisterFinishRequest(BaseModel):
    challenge_id: str
    credential_id: str
    label: str = "Hardware Security Key"
    public_key_pem: Optional[str] = None
    spki_b64url: Optional[str] = None
    transports: List[str] = Field(default_factory=lambda: ["usb", "internal"])


class PasskeyAuthBeginRequest(BaseModel):
    username: Optional[str] = None


class PasskeyAuthFinishRequest(BaseModel):
    challenge_id: str
    credential_id: str
    signature_b64url: str
    client_data_b64url: Optional[str] = None
    authenticator_data_b64url: Optional[str] = None
    sign_count: Optional[int] = None


@router.get("/passkeys")
def list_my_passkeys(
    actor: ActorContext = Depends(get_current_actor),
    store: SentinelDB = Depends(get_store),
) -> list[dict]:
    return store.list_webauthn_credentials(user_id=actor.user_id, org_id=actor.org_id)


@router.post("/passkeys/register/begin")
def passkey_register_begin(
    req: PasskeyRegisterBeginRequest,
    actor: ActorContext = Depends(get_current_actor),
    store: SentinelDB = Depends(get_store),
) -> dict:
    cid = f"WCH-{secrets.token_hex(8)}"
    challenge_b64u = _b64u_enc(secrets.token_bytes(32))
    _WEBAUTHN_CHALLENGES[cid] = {
        "kind": "register",
        "challenge": challenge_b64u,
        "user_id": actor.user_id,
        "username": actor.username,
        "expires_at": time.time() + 300,
    }
    return {
        "challenge_id": cid,
        "publicKey": {
            "challenge": challenge_b64u,
            "rp": {"name": "Sentinel Nexus AppSec", "id": os.getenv("WEBAUTHN_RP_ID", "localhost")},
            "user": {
                "id": _b64u_enc(actor.user_id.encode("utf-8")),
                "name": actor.username,
                "displayName": actor.username,
            },
            "pubKeyCredParams": [
                {"type": "public-key", "alg": -7},
                {"type": "public-key", "alg": -8},
                {"type": "public-key", "alg": -257},
            ],
            "timeout": 60000,
            "attestation": "none",
        },
        "label": req.label,
    }


@router.post("/passkeys/register/finish", status_code=status.HTTP_201_CREATED)
def passkey_register_finish(
    req: PasskeyRegisterFinishRequest,
    actor: ActorContext = Depends(get_current_actor),
    store: SentinelDB = Depends(get_store),
) -> dict:
    ch = _WEBAUTHN_CHALLENGES.pop(req.challenge_id, None)
    if not ch or ch.get("kind") != "register" or ch.get("user_id") != actor.user_id or time.time() > float(ch.get("expires_at", 0)):
        raise HTTPException(status_code=400, detail="Invalid or expired WebAuthn registration challenge")

    pem = (req.public_key_pem or "").strip()
    if not pem and req.spki_b64url:
        der = _b64u_dec(req.spki_b64url)
        pub_obj = serialization.load_der_public_key(der)
        pem = pub_obj.public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        ).decode("utf-8")
    if not pem:
        raise HTTPException(status_code=400, detail="Valid public_key_pem or spki_b64url required")
    try:
        serialization.load_pem_public_key(pem.encode("utf-8"))
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"Invalid passkey public key: {exc}")

    created = store.create_webauthn_credential(
        user_id=actor.user_id,
        org_id=actor.org_id,
        credential_id=req.credential_id.strip(),
        label=req.label,
        public_key_pem=pem,
        transports=req.transports,
    )
    store.append_audit_log(
        event_type="auth.passkey_registered",
        user=actor.username,
        user_id=actor.user_id,
        org_id=actor.org_id,
        details={"passkey_id": created["id"], "label": created["label"]},
    )
    return created


@router.post("/passkeys/authenticate/begin")
def passkey_auth_begin(
    req: PasskeyAuthBeginRequest,
    store: SentinelDB = Depends(get_store),
) -> dict:
    cid = f"WCH-{secrets.token_hex(8)}"
    challenge_b64u = _b64u_enc(secrets.token_bytes(32))
    allow_creds: list[dict] = []
    target_uid = None
    if req.username:
        u = store.get_user_by_username(req.username.strip())
        if u:
            target_uid = u["id"]
            allow_creds = [
                {"type": "public-key", "id": c["credential_id"], "transports": c.get("transports") or ["usb", "internal"]}
                for c in store.list_webauthn_credentials(user_id=u["id"])
            ]
    _WEBAUTHN_CHALLENGES[cid] = {
        "kind": "auth",
        "challenge": challenge_b64u,
        "user_id": target_uid,
        "expires_at": time.time() + 300,
    }
    return {
        "challenge_id": cid,
        "publicKey": {
            "challenge": challenge_b64u,
            "rpId": os.getenv("WEBAUTHN_RP_ID", "localhost"),
            "allowCredentials": allow_creds,
            "timeout": 60000,
            "userVerification": "preferred",
        },
    }


@router.post("/passkeys/authenticate/finish")
def passkey_auth_finish(
    req: PasskeyAuthFinishRequest,
    store: SentinelDB = Depends(get_store),
) -> dict:
    ch = _WEBAUTHN_CHALLENGES.pop(req.challenge_id, None)
    if not ch or ch.get("kind") != "auth" or time.time() > float(ch.get("expires_at", 0)):
        raise HTTPException(status_code=400, detail="Invalid or expired WebAuthn assertion challenge")

    cred = store.get_webauthn_credential(req.credential_id.strip())
    if not cred:
        raise HTTPException(status_code=401, detail="Unknown passkey credential_id")

    sig = _b64u_dec(req.signature_b64url.strip())
    if req.authenticator_data_b64url and req.client_data_b64url:
        auth_data = _b64u_dec(req.authenticator_data_b64url.strip())
        client_bytes = _b64u_dec(req.client_data_b64url.strip())
        try:
            cdata = json.loads(client_bytes.decode("utf-8"))
        except Exception:
            raise HTTPException(status_code=400, detail="Malformed clientDataJSON")
        if cdata.get("challenge") != ch["challenge"]:
            raise HTTPException(status_code=401, detail="WebAuthn challenge mismatch in clientDataJSON")
        signed_payload = auth_data + hashlib.sha256(client_bytes).digest()
        extracted_cnt = struct.unpack(">I", auth_data[33:37])[0] if len(auth_data) >= 37 else (req.sign_count or 0)
    else:
        signed_payload = ch["challenge"].encode("utf-8")
        extracted_cnt = int(req.sign_count or 0)

    if not _verify_webauthn_signature(cred["public_key_pem"], signed_payload, sig):
        raise HTTPException(status_code=401, detail="WebAuthn hardware passkey signature invalid")

    prev_cnt = int(cred.get("sign_count") or 0)
    if prev_cnt > 0 and extracted_cnt <= prev_cnt:
        raise HTTPException(status_code=401, detail="Cloned passkey detected (signCount regression)")
    if extracted_cnt > prev_cnt:
        store.update_webauthn_sign_count(cred["credential_id"], extracted_cnt)

    user = next((u for u in store.list_users() if u["id"] == cred["user_id"]), None)
    if not user:
        raise HTTPException(status_code=401, detail="Passkey owner not found")
    token = create_access_token(user)
    store.append_audit_log(
        event_type="auth.passkey_login",
        user=user["username"],
        user_id=user["id"],
        org_id=user.get("org_id") or "org_default",
        details={"passkey_id": cred["id"], "sign_count": extracted_cnt},
    )
    return {
        "access_token": token,
        "token_type": "bearer",
        "passkey_verified": True,
        "user": {"id": user["id"], "username": user["username"], "role": user["role"]},
    }


@router.delete("/passkeys/{cred_id}")
def delete_my_passkey(
    cred_id: str,
    actor: ActorContext = Depends(get_current_actor),
    store: SentinelDB = Depends(get_store),
) -> dict:
    uid_filter = None if actor.normalized_role == "admin" else actor.user_id
    if not store.delete_webauthn_credential(cred_id, user_id=uid_filter, org_id=actor.org_id):
        raise HTTPException(status_code=404, detail="Passkey not found")
    return {"deleted": True, "passkey_id": cred_id}


def _require_scim_or_admin(
    authorization: str = Header(default=""),
    x_api_key: str = Header(default="", alias="X-API-Key"),
    x_scim_token: str = Header(default=""),
    store: SentinelDB = Depends(get_store),
) -> ActorContext:
    scim_secret = os.getenv("SCIM_BEARER_TOKEN", "").strip()
    bearer_tok = authorization.split(" ", 1)[1].strip() if authorization.startswith("Bearer ") else ""
    if scim_secret and (
        (x_scim_token and hmac.compare_digest(x_scim_token.strip(), scim_secret))
        or (bearer_tok and hmac.compare_digest(bearer_tok, scim_secret))
    ):
        return ActorContext(user_id="scim-idp", username="scim-sync", email="scim@nexus.local", role="admin", org_id="org_default")

    raw_tok = x_api_key.strip() if x_api_key.startswith("nxp_") else bearer_tok
    if raw_tok.startswith("nxp_"):
        rec = store.authenticate_api_token(raw_tok)
        if rec and rec["role"].lower() == "admin":
            return ActorContext(user_id=rec["user_id"], username=rec["username"], email=rec["email"], role="admin", org_id=rec["org_id"])
    elif raw_tok:
        from nexus_api.security import decode_and_verify_token
        try:
            claims = decode_and_verify_token(raw_tok)
            if str(claims.get("role") or "").lower() == "admin":
                return ActorContext(
                    user_id=str(claims.get("sub") or "admin"),
                    username=str(claims.get("username") or "admin"),
                    email=str(claims.get("email") or ""),
                    role="admin",
                    org_id=str(claims.get("org_id") or "org_default"),
                )
        except Exception:
            pass
    raise HTTPException(status_code=403, detail="SCIM 2.0 provisioning requires admin or valid SCIM_BEARER_TOKEN")


class SCIMUserCreateRequest(BaseModel):
    userName: str
    emails: List[Dict[str, Any]] = Field(default_factory=list)
    active: bool = True
    role: Optional[str] = "developer"
    externalId: Optional[str] = None


class SCIMGroupSyncRequest(BaseModel):
    displayName: str
    externalId: Optional[str] = None
    mappedRole: str = "developer"
    projectIds: List[str] = Field(default_factory=list)
    members: List[Dict[str, Any]] = Field(default_factory=list)


@router.get("/scim/v2/Users")
def scim_list_users(
    actor: ActorContext = Depends(_require_scim_or_admin),
    store: SentinelDB = Depends(get_store),
) -> dict:
    users = [u for u in store.list_users() if (u.get("org_id") or "org_default") == actor.org_id]
    resources = [
        {
            "schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"],
            "id": u["id"],
            "userName": u["username"],
            "emails": [{"value": u["email"], "primary": True}],
            "active": True,
            "role": u["role"],
        }
        for u in users
    ]
    return {"schemas": ["urn:ietf:params:scim:api:messages:2.0:ListResponse"], "totalResults": len(resources), "Resources": resources}


@router.post("/scim/v2/Users", status_code=status.HTTP_201_CREATED)
def scim_create_user(
    req: SCIMUserCreateRequest,
    actor: ActorContext = Depends(_require_scim_or_admin),
    store: SentinelDB = Depends(get_store),
) -> dict:
    email = next((str(e.get("value") or "") for e in req.emails if isinstance(e, dict) and e.get("value")), "")
    if not email:
        email = req.userName if "@" in req.userName else f"{req.userName}@scim.local"
    uname = req.userName.split("@", 1)[0]
    target_role = req.role if req.role in {"admin", "secops", "developer", "auditor"} else "developer"
    existing = store.get_user_by_email(email) or store.get_user_by_username(uname)
    if existing:
        user = store.update_user(existing["id"], role=target_role, email=email) or existing
    else:
        user = store.create_user(
            username=uname,
            email=email,
            password=secrets.token_urlsafe(24),
            role=target_role,
            org_id=actor.org_id,
        )
    return {
        "schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"],
        "id": user["id"],
        "userName": user["username"],
        "emails": [{"value": user["email"], "primary": True}],
        "active": req.active,
        "role": user["role"],
    }


def _apply_scim_group_rbac(
    store: SentinelDB,
    *,
    org_id: str,
    display_name: str,
    external_id: Optional[str],
    mapped_role: str,
    project_ids: List[str],
    members: List[Dict[str, Any]],
    actor_name: str,
    group_id: Optional[str] = None,
) -> Dict[str, Any]:
    role = mapped_role.strip().lower()
    if role not in {"admin", "secops", "developer", "auditor"}:
        role = "secops" if "sec" in display_name.lower() else "developer"

    synced_users: list[dict] = []
    for m in members:
        val = str(m.get("value") or m.get("email") or m.get("userName") or m.get("display") or "").strip()
        if not val:
            continue
        email = val if "@" in val else str(m.get("email") or f"{val}@scim.local")
        uname = val.split("@", 1)[0]
        user = (
            next((u for u in store.list_users() if u["id"] == val), None)
            or store.get_user_by_email(email)
            or store.get_user_by_username(uname)
        )
        if not user:
            user = store.create_user(
                username=uname,
                email=email,
                password=secrets.token_urlsafe(24),
                role=role,
                org_id=org_id,
            )
        else:
            user = store.update_user(user["id"], role=role) or user
        for pid in project_ids:
            store.assign_user_to_project(pid, user["id"], role="member")
        synced_users.append({"id": user["id"], "username": user["username"], "email": user["email"], "role": role})

    saved = store.upsert_scim_group(
        group_id=group_id,
        org_id=org_id,
        external_id=external_id,
        display_name=display_name,
        mapped_role=role,
        project_ids=project_ids,
        members=synced_users,
    )
    store.append_audit_log(
        event_type="auth.scim_group_synced",
        user=actor_name,
        org_id=org_id,
        details={"group_id": saved["id"], "display_name": display_name, "mapped_role": role, "members_synced": len(synced_users), "projects": len(project_ids)},
    )
    return saved


@router.get("/scim/v2/Groups")
def scim_list_groups(
    actor: ActorContext = Depends(_require_scim_or_admin),
    store: SentinelDB = Depends(get_store),
) -> dict:
    groups = store.list_scim_groups(org_id=actor.org_id)
    return {
        "schemas": ["urn:ietf:params:scim:api:messages:2.0:ListResponse"],
        "totalResults": len(groups),
        "Resources": groups,
    }


@router.post("/scim/v2/Groups", status_code=status.HTTP_201_CREATED)
def scim_create_group(
    req: SCIMGroupSyncRequest,
    actor: ActorContext = Depends(_require_scim_or_admin),
    store: SentinelDB = Depends(get_store),
) -> dict:
    return _apply_scim_group_rbac(
        store,
        org_id=actor.org_id,
        display_name=req.displayName,
        external_id=req.externalId,
        mapped_role=req.mappedRole,
        project_ids=req.projectIds,
        members=req.members,
        actor_name=actor.username,
    )


@router.put("/scim/v2/Groups/{group_id}")
def scim_update_group(
    group_id: str,
    req: SCIMGroupSyncRequest,
    actor: ActorContext = Depends(_require_scim_or_admin),
    store: SentinelDB = Depends(get_store),
) -> dict:
    return _apply_scim_group_rbac(
        store,
        org_id=actor.org_id,
        group_id=group_id,
        display_name=req.displayName,
        external_id=req.externalId,
        mapped_role=req.mappedRole,
        project_ids=req.projectIds,
        members=req.members,
        actor_name=actor.username,
    )
