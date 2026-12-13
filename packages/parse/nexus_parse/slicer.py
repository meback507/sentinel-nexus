"""Source-to-sink code slicer and strict LLM evidence line validator."""

from __future__ import annotations

import re
from nexus_core.models import CodeSlice, SliceLine, TriageVerdict

_SANITIZER_PATTERNS = [
    re.compile(r"\b(sanitize|escape|html\.escape|bleach\.clean|DOMPurify|shlex\.quote|re\.escape|parameterize)\b", re.I),
]
_SOURCE_PATTERNS = [
    re.compile(r"\b(request\.|req\.|args|params|query|form|body|headers|input\(|sys\.argv|os\.environ)\b", re.I),
]
_SINK_PATTERNS = [
    re.compile(r"\b(execute|raw|query|eval|exec|system|popen|subprocess|loads|yaml\.load|innerHTML|open)\b", re.I),
]


class CodeSlicer:
    """Extracts a precise, line-numbered CodeSlice around a finding for LLM triage & fix."""

    @classmethod
    def slice_from_content(
        cls,
        *,
        file_path: str,
        content: str,
        line_start: int,
        line_end: int,
        padding: int = 12,
        callee_summaries: list[str] | None = None,
        framework_hints: list[str] | None = None,
    ) -> CodeSlice:
        raw_lines = content.splitlines()
        total = len(raw_lines)
        if total == 0:
            return CodeSlice(file_path=file_path, start_line=1, end_line=1)

        s_line = max(1, line_start - padding)
        e_line = min(total, line_end + padding)

        slice_lines: list[SliceLine] = []
        sanitizers: list[str] = []

        for idx in range(s_line, e_line + 1):
            text = raw_lines[idx - 1]
            role = "context"
            if line_start <= idx <= line_end:
                role = "sink" if any(p.search(text) for p in _SINK_PATTERNS) else "flow"
            elif any(p.search(text) for p in _SOURCE_PATTERNS):
                role = "source"
            for sp in _SANITIZER_PATTERNS:
                m = sp.search(text)
                if m:
                    role = "sanitizer"
                    sanitizers.append(m.group(1))
            slice_lines.append(SliceLine(line=idx, content=text, role=role))

        return CodeSlice(
            file_path=file_path,
            start_line=s_line,
            end_line=e_line,
            lines=slice_lines,
            callee_summaries=callee_summaries or [],
            sanitizers_on_path=list(dict.fromkeys(sanitizers)),
            framework_hints=framework_hints or [],
        )


def validate_evidence_against_slice(verdict: TriageVerdict, code_slice: CodeSlice) -> TriageVerdict:
    """Enforces Section 6 & 11.6: every evidence reference must exist in the supplied CodeSlice.

    If any evidence file:line reference does not resolve inside code_slice, discard the verdict
    and fail closed to 'uncertain'.
    """
    for ref in verdict.evidence:
        if not code_slice.has_line(ref.file_path, ref.line):
            return TriageVerdict(
                verdict="uncertain",
                confidence=0.0,
                rationale=(
                    "Discarded LLM verdict: cited evidence "
                    f"{ref.file_path}:{ref.line} does not exist in the supplied code slice."
                ),
                evidence=[],
                missing_context=list(verdict.missing_context) + [f"Resolvable evidence for {ref.file_path}:{ref.line}"],
                sanitizer_found=False,
                attacker_controlled_source=False,
            )
    return verdict
