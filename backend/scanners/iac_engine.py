"""Backward-compatibility shim forwarding to `nexus_detectors.iac`."""

import backend  # noqa: F401
from nexus_detectors.iac import IAC_RULES, IaCDetector, IaCEngine

__all__ = ["IAC_RULES", "IaCDetector", "IaCEngine"]
