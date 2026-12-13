"""Safety-first FP Decision Policy & Active-Learning Review Queue (Spec Section 11.3 & 11.4)."""

from __future__ import annotations

from typing import Literal, Optional

from pydantic import BaseModel

from nexus_core.models import FPScore, Finding, Severity, TriageVerdict


class FPEvaluationDecision(BaseModel):
    action: Literal["suppress_by_model", "needs_review", "show_normal"]
    reason: str
    auto_suppress_blocked_by_safety: bool = False
    uncertainty_score: float = 0.0


def apply_fp_decision_policy(
    finding: Finding,
    fp_score: FPScore,
    verdict: Optional[TriageVerdict] = None,
    *,
    auto_suppress_enabled: bool = True,
) -> FPEvaluationDecision:
    """Enforces Section 11.4 safety rules:
    1. Secrets, CISA KEV CVEs, CVSS >= 9, or CRITICAL findings are NEVER auto-suppressed.
    2. Auto-suppress only when p_fp >= 0.92 AND LLM verdict == 'false_positive' with valid evidence & confidence >= 0.8.
    3. 0.35 <= p_fp < 0.92 or verdict == 'uncertain' -> needs_review.
    """
    uncertainty = round(1.0 - abs(fp_score.p_false_positive - 0.5) * 2.0, 4)

    is_secret = finding.origin == "secret" or "secret" in finding.engine.lower()
    is_critical_or_kev = (
        finding.in_kev
        or finding.cvss_score >= 9.0
        or finding.severity == Severity.CRITICAL
    )
    if is_secret or is_critical_or_kev:
        return FPEvaluationDecision(
            action="needs_review" if fp_score.p_false_positive >= 0.35 else "show_normal",
            reason="Safety guard: secrets, KEV CVEs, CVSS>=9, and critical findings cannot be auto-suppressed.",
            auto_suppress_blocked_by_safety=True,
            uncertainty_score=uncertainty,
        )

    if (
        auto_suppress_enabled
        and fp_score.p_false_positive >= 0.92
        and verdict is not None
        and verdict.verdict == "false_positive"
        and verdict.confidence >= 0.8
        and len(verdict.evidence) > 0
    ):
        return FPEvaluationDecision(
            action="suppress_by_model",
            reason="High calibrated p_fp (>=0.92) corroborated by slice-verified LLM false_positive verdict.",
            uncertainty_score=uncertainty,
        )

    if fp_score.p_false_positive >= 0.35 or (verdict is not None and verdict.verdict == "uncertain"):
        return FPEvaluationDecision(
            action="needs_review",
            reason="Uncertain band [0.35, 0.92) or uncertain LLM verdict — queued for human review.",
            uncertainty_score=uncertainty,
        )

    return FPEvaluationDecision(
        action="show_normal",
        reason="Low false-positive probability (<0.35); surfaced normally.",
        uncertainty_score=uncertainty,
    )


def rank_review_queue(items: list[tuple[Finding, FPScore]]) -> list[tuple[Finding, FPScore, float]]:
    """Orders findings by uncertainty (closest to p=0.50 first) for highest information gain."""
    scored = [
        (f, s, round(abs(s.p_false_positive - 0.5), 4))
        for f, s in items
        if 0.35 <= s.p_false_positive < 0.92
    ]
    scored.sort(key=lambda row: row[2])
    return scored
