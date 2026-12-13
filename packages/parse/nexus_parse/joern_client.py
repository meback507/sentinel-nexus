"""Sandboxed Joern CPG client interface with shallow AST fallback (Section 21.8)."""

from __future__ import annotations

import logging
from dataclasses import dataclass, field

from nexus_core.models import AnalysisDepth

logger = logging.getLogger("nexus.parse.joern")


@dataclass
class CPGResult:
    available: bool
    analysis_depth: AnalysisDepth
    flows: list[dict[str, str]] = field(default_factory=list)
    notes: str = ""


class JoernClient:
    """Queries a pooled Joern server when available; degrades cleanly to AST/shallow mode."""

    def __init__(self, endpoint: str | None = None, timeout_s: int = 30) -> None:
        self.endpoint = (endpoint or "").strip()
        self.timeout_s = timeout_s

    def is_available(self) -> bool:
        return bool(self.endpoint)

    def analyze_workspace(self, workspace_path: str) -> CPGResult:
        if not self.endpoint:
            return CPGResult(
                available=False,
                analysis_depth=AnalysisDepth.AST,
                notes="Joern server not configured; using tree-sitter/AST analysis depth.",
            )
        # Future HTTP/gRPC bridge to sandboxed Joern worker
        logger.info("Joern endpoint %s configured; returning shallow fallback until worker attached.", self.endpoint)
        return CPGResult(
            available=False,
            analysis_depth=AnalysisDepth.SHALLOW,
            notes="Joern worker fallback active.",
        )
