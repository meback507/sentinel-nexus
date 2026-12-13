"""ThreatGate Ed25519 Cryptographic Engine."""

import base64
import hashlib
import re
from typing import Optional, Tuple

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519

SEAL_HEADER = "<!-- SECURITY TAMPER-PROOF SEAL (Ed25519) -->"
SEAL_REGEX = r"\*\*Digital Seal:\*\*\s*`([^`]+)`"


def generate_keypair() -> Tuple[bytes, bytes]:
    private_key = ed25519.Ed25519PrivateKey.generate()
    public_key = private_key.public_key()
    priv_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    pub_pem = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return priv_pem, pub_pem


def compute_code_digest(code_content: str) -> str:
    normalized = code_content.replace("\r\n", "\n").strip()
    return hashlib.sha256(normalized.encode("utf-8")).hexdigest()


def sign_payload(code_content: str, report_body: str, private_key_pem: bytes) -> str:
    private_key = serialization.load_pem_private_key(private_key_pem, password=None)
    code_hash = compute_code_digest(code_content)
    normalized_report = report_body.replace("\r\n", "\n").strip()
    payload = f"{code_hash}\n{normalized_report}".encode("utf-8")
    signature = private_key.sign(payload)
    return base64.b64encode(signature).decode("utf-8")


def verify_payload(code_content: str, report_body: str, signature_b64: str, public_key_pem: bytes) -> bool:
    try:
        public_key = serialization.load_pem_public_key(public_key_pem)
        code_hash = compute_code_digest(code_content)
        normalized_report = report_body.replace("\r\n", "\n").strip()
        payload = f"{code_hash}\n{normalized_report}".encode("utf-8")
        signature = base64.b64decode(signature_b64.strip())
        public_key.verify(signature, payload)
        return True
    except Exception:
        return False


def extract_seal_from_markdown(markdown_content: str) -> Tuple[str, Optional[str]]:
    content = markdown_content.replace("\r\n", "\n")
    if SEAL_HEADER in content:
        parts = content.split(SEAL_HEADER)
        body = parts[0].strip()
        match = re.search(SEAL_REGEX, parts[1])
        return body, (match.group(1).strip() if match else None)
    match = re.search(SEAL_REGEX, content)
    if match:
        return content[:match.start()].strip(), match.group(1).strip()
    return content.strip(), None


def embed_seal_into_markdown(report_body: str, seal_b64: str) -> str:
    body = report_body.replace("\r\n", "\n").strip()
    return f"{body}\n\n{SEAL_HEADER}\n**Digital Seal:** `{seal_b64}`\n"
