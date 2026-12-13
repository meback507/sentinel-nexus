"""LLM Slice Triager implementing `nexus_core.contracts.Triager` with strict evidence validation."""

from __future__ import annotations

from typing import Optional

from nexus_core.models import (
    CodeSlice,
    EvidenceRef,
    Finding,
    LLMPolicy,
    LLMRequest,
    ProjectMemory,
    TriageVerdict,
)
from nexus_llm.gateway import DefaultLLMGateway, LLMService
from nexus_llm.prompts import escape_untrusted_code, get_prompt_template
from nexus_parse.slicer import validate_evidence_against_slice


class NexusTriager:
    """Implements `nexus_core.contracts.Triager` (Spec Section 6, 11, 19)."""

    def __init__(self, llm_gateway: Optional[DefaultLLMGateway] = None, llm_policy: LLMPolicy = LLMPolicy.LOCAL_ONLY) -> None:
        self.llm_gateway = llm_gateway
        self.llm_policy = llm_policy

    def triage(self, finding: Finding, code_slice: CodeSlice, memory: list[ProjectMemory]) -> TriageVerdict:
        if self.llm_gateway and self.llm_policy != LLMPolicy.NONE:
            tpl = get_prompt_template("triage.v1")
            mem_text = "; ".join(f"[{m.scope}] {m.instruction}" for m in memory) or "None"
            ctx_meta = (
                f"callees={code_slice.callee_summaries}, "
                f"sanitizers={code_slice.sanitizers_on_path}, "
                f"frameworks={code_slice.framework_hints}"
            )
            resp = self.llm_gateway.complete(
                LLMRequest(
                    template_id=tpl.id,
                    template_version=tpl.version,
                    system_prompt=tpl.system_prompt,
                    user_prompt=tpl.user_template.format(
                        finding_meta=f"{finding.rule_id} ({finding.cwe}): {finding.title}",
                        memories=mem_text,
                        numbered_lines=escape_untrusted_code(code_slice.render_numbered()),
                        context_meta=escape_untrusted_code(ctx_meta),
                    ),
                    output_schema=tpl.output_schema,
                    project_id=finding.project_id,
                    scan_id=finding.scan_id,
                    llm_policy=self.llm_policy,
                )
            )
            if resp.success and resp.content_json:
                try:
                    raw_ev = resp.content_json.get("evidence", [])
                    ev_refs = [
                        EvidenceRef(**e) if isinstance(e, dict) else EvidenceRef(file_path=code_slice.file_path, line=int(e))
                        for e in raw_ev
                    ]
                    verdict = TriageVerdict(
                        verdict=resp.content_json["verdict"],
                        confidence=float(resp.content_json["confidence"]),
                        rationale=str(resp.content_json["rationale"])[:800],
                        evidence=ev_refs,
                        missing_context=list(resp.content_json.get("missing_context", [])),
                        sanitizer_found=bool(resp.content_json.get("sanitizer_found", False)),
                        attacker_controlled_source=bool(resp.content_json.get("attacker_controlled_source", False)),
                    )
                    return validate_evidence_against_slice(verdict, code_slice)
                except Exception:
                    return TriageVerdict(
                        verdict="uncertain",
                        confidence=0.0,
                        rationale="LLM returned malformed triage schema; failing closed to uncertain.",
                        evidence=[],
                        missing_context=["Valid schema verdict"],
                    )

        # Deterministic offline triage fallback grounded in real slice lines
        conf = LLMService.evaluate_finding_confidence({
            "title": finding.title,
            "file_path": finding.file_path,
            "cve_id": finding.cve,
            "cwe_id": finding.cwe,
            "reachability": finding.reachability.value,
            "cisa_kev": finding.in_kev,
            "epss_score": finding.epss_score,
        })
        if code_slice.sanitizers_on_path:
            ev = [EvidenceRef(file_path=code_slice.file_path, line=finding.line_start, note="Sanitizer detected in slice")]
            verdict = TriageVerdict(
                verdict="uncertain",
                confidence=0.55,
                rationale=f"Detected sanitizer(s) {code_slice.sanitizers_on_path} in slice; review whether sink is fully guarded.",
                evidence=ev,
                sanitizer_found=True,
                attacker_controlled_source=any(ln.role == "source" for ln in code_slice.lines),
            )
            return validate_evidence_against_slice(verdict, code_slice)

        is_fp_cand = bool(conf.get("is_false_positive_candidate"))
        v_str = "false_positive" if is_fp_cand else ("true_positive" if conf["confidence_score"] >= 0.85 else "uncertain")
        ev = (
            [EvidenceRef(file_path=code_slice.file_path, line=finding.line_start, note="Reported sink line")]
            if code_slice.has_line(code_slice.file_path, finding.line_start)
            else []
        )
        verdict = TriageVerdict(
            verdict=v_str,
            confidence=round(float(conf["confidence_score"]), 3),
            rationale=str(conf["rationale"])[:800],
            evidence=ev,
            sanitizer_found=False,
            attacker_controlled_source=any(ln.role == "source" for ln in code_slice.lines),
        )
        return validate_evidence_against_slice(verdict, code_slice)
