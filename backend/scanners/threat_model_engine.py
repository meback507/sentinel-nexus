"""Backward-compatibility shim forwarding to `nexus_detectors.threatgate.repo_engine`."""

import backend  # noqa: F401
from nexus_detectors.threatgate.repo_engine import ThreatModelEngine

__all__ = ["ThreatModelEngine"]
