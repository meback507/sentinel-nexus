"""Backward-compatibility shim forwarding to `nexus_detectors.sast`."""

import backend  # noqa: F401
from nexus_detectors.sast import BUILTIN_SAST_RULES, CORE_BUILTIN_RULES, SASTDetector, SASTEngine

__all__ = ["BUILTIN_SAST_RULES", "CORE_BUILTIN_RULES", "SASTDetector", "SASTEngine"]
