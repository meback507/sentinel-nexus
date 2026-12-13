"""Backward-compatibility shim forwarding to `nexus_risk.scorer`."""

import backend  # noqa: F401
from nexus_risk.scorer import CVSSService

__all__ = ["CVSSService"]
