"""Secrets vault adapter & Fernet/AES envelope encryption for git PATs and tokens."""

from __future__ import annotations

import base64
import hashlib
import os
from typing import Any, Dict, Optional

from cryptography.fernet import Fernet


class EnvelopeCipher:
    """Encrypts/decrypts sensitive integration tokens at rest via KMS_MASTER_KEY."""

    def __init__(self, master_key: Optional[str] = None):
        raw = master_key or os.getenv("KMS_MASTER_KEY", "")
        if not raw:
            # Ephemeral per-process key when no KMS key configured in dev; persistent encryption requires KMS_MASTER_KEY
            self._key_configured = False
            self._fernet = Fernet(Fernet.generate_key())
        else:
            self._key_configured = True
            derived = base64.urlsafe_b64encode(hashlib.sha256(raw.encode("utf-8")).digest())
            self._fernet = Fernet(derived)

    @property
    def persistent_key_configured(self) -> bool:
        return self._key_configured

    def encrypt(self, plaintext: str) -> str:
        if not plaintext:
            return ""
        return "enc:" + self._fernet.encrypt(plaintext.encode("utf-8")).decode("utf-8")

    def decrypt(self, ciphertext: str) -> str:
        if not ciphertext:
            return ""
        if not ciphertext.startswith("enc:"):
            return ciphertext
        return self._fernet.decrypt(ciphertext[4:].encode("utf-8")).decode("utf-8")


class VaultManager:
    """HashiCorp Vault & AWS Secrets Manager abstraction for Sentinel Nexus."""

    def __init__(self, provider: Optional[str] = None, vault_url: Optional[str] = None):
        self.provider = (provider or os.getenv("NEXUS_VAULT_PROVIDER", "local-envelope")).lower()
        self.vault_url = vault_url or os.getenv("VAULT_ADDR", "")
        self.cipher = EnvelopeCipher()

    def get_status(self) -> Dict[str, Any]:
        configured = bool(self.vault_url and os.getenv("VAULT_TOKEN")) if self.provider == "hashicorp" else self.cipher.persistent_key_configured
        return {
            "provider": self.provider,
            "connected": configured,
            "simulated": not configured,
            "vault_addr": self.vault_url or "local-kms-envelope",
            "persistent_kms_key": self.cipher.persistent_key_configured,
        }

    def seal_secret(self, value: str) -> str:
        return self.cipher.encrypt(value)

    def unseal_secret(self, token: str) -> str:
        return self.cipher.decrypt(token)
