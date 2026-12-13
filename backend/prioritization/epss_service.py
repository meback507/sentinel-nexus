"""Backward-compatibility shim forwarding to `nexus_risk.intel_sync`."""

import backend  # noqa: F401
from nexus_risk.intel_sync import EPSSRecord, EPSSService, epss_service

__all__ = ["EPSSRecord", "EPSSService", "epss_service"]
