"""Backward-compatibility shim forwarding to `nexus_risk.intel_sync`."""

import backend  # noqa: F401
from nexus_risk.intel_sync import KNOWN_CISA_KEV, CISAService, cisa_service

__all__ = ["CISAService", "KNOWN_CISA_KEV", "cisa_service"]
