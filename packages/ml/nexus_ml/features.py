"""Feature vector snapshot builder for FP reduction & incident forecasting (Spec Section 11.2)."""

from __future__ import annotations

from nexus_core.models import CodeSlice, Exposure, FeatureVector, Finding, Reachability, Severity

_SEV_NUM = {
    Severity.CRITICAL: 1.0,
    Severity.HIGH: 0.78,
    Severity.MEDIUM: 0.55,
    Severity.LOW: 0.25,
    Severity.INFO: 0.1,
}

_EXP_SCORE = {
    Exposure.INTERNET: 1.0,
    Exposure.INTERNAL: 0.6,
    Exposure.OFFLINE: 0.3,
}


def build_feature_vector(
    finding: Finding,
    *,
    code_slice: CodeSlice | None = None,
    exposure: Exposure = Exposure.INTERNAL,
    rule_hist_precision: float = 0.75,
    author_hist_fp_rate: float = 0.20,
    confirmed_variants_count: int = 0,
    age_days: int = 0,
) -> FeatureVector:
    norm_path = (finding.file_path or "").replace("\\", "/").lower()
    is_test = any(p in norm_path for p in ("/test", "/tests/", "test_", "_test.", "/mock", "/fixture"))
    is_generated = any(p in norm_path for p in ("/generated/", ".pb.go", "_pb2.py", "/dist/", "/build/"))
    is_vendored = any(p in norm_path for p in ("/vendor/", "/node_modules/", "/third_party/"))

    sanitizers = len(code_slice.sanitizers_on_path) if code_slice else 0
    path_len = sum(1 for ln in code_slice.lines if ln.role in ("source", "flow", "sink")) if code_slice else 1

    return FeatureVector(
        finding_id=finding.id,
        rule_id=finding.rule_id,
        cwe=finding.cwe or "",
        engine=finding.engine,
        severity_num=_SEV_NUM.get(finding.severity, 0.5),
        rule_hist_precision=rule_hist_precision,
        sink_kind=finding.details.get("sink_kind", finding.rule_id),
        taint_path_length=max(1, path_len),
        sanitizer_count=sanitizers,
        is_test_file=is_test,
        is_generated=is_generated,
        is_vendored=is_vendored,
        reachable=(finding.reachability != Reachability.DORMANT),
        exposure_score=_EXP_SCORE.get(exposure, 0.6),
        auth_required=bool(finding.details.get("auth_required", True)),
        confirmed_variants_count=confirmed_variants_count,
        author_hist_fp_rate=author_hist_fp_rate,
        age_days=age_days,
    )
