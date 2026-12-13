"""Backward-compatibility shim forwarding to `nexus_detectors.threatgate.engine`."""

import src.threatgate  # noqa: F401
from nexus_detectors.threatgate.engine import ThreatEngine, ThreatGateDetector

__all__ = ["ThreatEngine", "ThreatGateDetector"]
