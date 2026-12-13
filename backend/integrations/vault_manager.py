"""Backward-compatibility shim forwarding to `nexus_integrations.vault`."""

import backend  # noqa: F401
from nexus_integrations.vault import EnvelopeCipher, VaultManager

__all__ = ["EnvelopeCipher", "VaultManager"]
