"""Detector registry, RawFinding conversion, and Finding normalization + AST fingerprinting."""

from __future__ import annotations

import hashlib
import os
import uuid
from typing import Any, Dict, Iterable, List, Optional

from nexus_core.contracts import Detector
from nexus_core.models import (
    AnalysisDepth,
    Finding,
    RawFinding,
    Reachability,
    ScanContext,
    Severity,
    raw_to_finding,
)
from nexus_parse.fingerprint import compute_finding_fingerprint, compute_snippet_hash


def _parse_severity(raw_sev: Any) -> Severity:
    val = str(raw_sev or "MEDIUM").strip().upper()
    try:
        return Severity(val)
    except ValueError:
        return Severity.MEDIUM


def _parse_reach(raw_reach: Any) -> Reachability:
    val = str(raw_reach or "UNKNOWN").strip().upper()
    try:
        return Reachability(val)
    except ValueError:
        return Reachability.UNKNOWN


def dict_to_raw_finding(item: Dict[str, Any], *, engine: str, origin: str) -> RawFinding:
    known_keys = {
        "rule_id", "title", "description", "remediation", "severity", "cwe_id", "cwe", "cve_id", "cve",
        "language", "file_path", "file", "line_start", "line", "line_end", "code_snippet", "snippet",
        "package_name", "installed_version", "fixed_version", "license", "cvss_score", "cvss_vector",
        "standards", "reachability", "reachability_status", "analysis_depth", "type",
    }
    extra = {k: v for k, v in item.items() if k not in known_keys}
    l_start = int(item.get("line_start") or item.get("line") or 1)
    l_end = max(l_start, int(item.get("line_end") or l_start))
    depth_str = item.get("analysis_depth") or AnalysisDepth.AST.value
    try:
        depth = AnalysisDepth(depth_str)
    except ValueError:
        depth = AnalysisDepth.SHALLOW
    return RawFinding(
        engine=engine,
        rule_id=str(item.get("rule_id") or item.get("id") or "NEXUS-RULE"),
        title=str(item.get("title") or "Security Finding"),
        description=str(item.get("description") or ""),
        remediation=str(item.get("remediation") or ""),
        severity=_parse_severity(item.get("severity")),
        cwe=item.get("cwe_id") or item.get("cwe"),
        cve=item.get("cve_id") or item.get("cve"),
        language=item.get("language"),
        file_path=str(item.get("file_path") or item.get("file") or "unknown"),
        line_start=l_start,
        line_end=l_end,
        code_snippet=str(item.get("code_snippet") or item.get("snippet") or ""),
        sink_symbol=str(item.get("rule_id") or ""),
        origin=origin,  # type: ignore[arg-type]
        analysis_depth=depth,
        reachability=_parse_reach(item.get("reachability") or item.get("reachability_status")),
        package_name=item.get("package_name"),
        installed_version=item.get("installed_version"),
        fixed_version=item.get("fixed_version"),
        license=item.get("license"),
        cvss_score=float(item.get("cvss_score")) if item.get("cvss_score") is not None else None,
        cvss_vector=item.get("cvss_vector"),
        standards=list(item.get("standards") or []),
        details=extra,
    )


class DetectorRegistry:
    """Registry managing all Detector Protocol plugins and normalizing outputs into Finding objects."""

    def __init__(self, detectors: Optional[List[Detector]] = None) -> None:
        self._detectors: List[Detector] = list(detectors or [])

    def register(self, detector: Detector) -> None:
        self._detectors.append(detector)

    @property
    def detectors(self) -> List[Detector]:
        return list(self._detectors)

    def run_all(self, ctx: ScanContext, enabled_ids: Optional[set[str]] = None) -> List[Finding]:
        raw_findings: List[RawFinding] = []
        for det in self._detectors:
            if enabled_ids is not None and det.id not in enabled_ids:
                continue
            raw_findings.extend(det.detect(ctx))
        return self.normalize_and_fingerprint(raw_findings, ctx)

    def normalize_and_fingerprint(self, raw_findings: Iterable[RawFinding], ctx: ScanContext) -> List[Finding]:
        results: List[Finding] = []
        file_cache: Dict[str, str] = {}
        for raw in raw_findings:
            fp_rel = raw.file_path.replace("\\", "/")
            if fp_rel not in file_cache and ctx.workspace_path:
                abs_p = os.path.join(ctx.workspace_path, fp_rel)
                if os.path.isfile(abs_p):
                    try:
                        with open(abs_p, "r", encoding="utf-8", errors="ignore") as f:
                            file_cache[fp_rel] = f.read()
                    except Exception:
                        file_cache[fp_rel] = ""
            code_content = file_cache.get(fp_rel, "")
            fingerprint = compute_finding_fingerprint(
                project_id=ctx.project_id,
                rule_id=raw.rule_id,
                file_path=fp_rel,
                language=raw.language,
                code_content=code_content or None,
                snippet=raw.code_snippet,
                line_start=raw.line_start,
                line_end=raw.line_end,
                sink_symbol=raw.sink_symbol or raw.rule_id,
                package_name=raw.package_name,
                cve_id=raw.cve,
            )
            snip_hash = compute_snippet_hash(raw.code_snippet)
            fid = f"FND-{hashlib.sha256(f'{ctx.scan_id}:{fingerprint}:{uuid.uuid4().hex[:6]}'.encode()).hexdigest()[:12].upper()}"
            results.append(
                raw_to_finding(
                    raw,
                    finding_id=fid,
                    project_id=ctx.project_id,
                    scan_id=ctx.scan_id,
                    fingerprint=fingerprint,
                    snippet_hash=snip_hash,
                )
            )
        return results


def default_registry() -> DetectorRegistry:
    from .apispec import APISpecDetector
    from .iac import IaCDetector
    from .llm_detector import LLMCandidateDetector
    from .llm_guard import LLMGuardDetector
    from .sast import SASTDetector
    from .sca import SCADetector
    from .secrets import SecretDetector
    from .threatgate import ThreatGateDetector

    return DetectorRegistry([
        SASTDetector(),
        SCADetector(),
        SecretDetector(),
        IaCDetector(),
        APISpecDetector(),
        LLMGuardDetector(),
        LLMCandidateDetector(),
        ThreatGateDetector(),
    ])
