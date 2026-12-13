"""Backward-compatibility shim forwarding to `nexus_detectors.llm_guard`."""

import backend  # noqa: F401
from nexus_detectors.llm_guard import LLMGuardDetector, LLMSecurityScanner

__all__ = ["LLMGuardDetector", "LLMSecurityScanner"]
