"""Backward-compatibility shim forwarding to `nexus_detectors.threatgate.schemas`."""

import src.threatgate  # noqa: F401
from nexus_detectors.threatgate.schemas import Severity, StrideCategory, ThreatDeltaReport, ThreatItem, ThreatModelReport

__all__ = ["Severity", "StrideCategory", "ThreatDeltaReport", "ThreatItem", "ThreatModelReport"]
