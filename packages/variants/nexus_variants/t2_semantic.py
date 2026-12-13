"""Tier 2 Semantic Flow Variant Similarity (Spec Section 10.1)."""

from __future__ import annotations

import re
from dataclasses import dataclass, field


@dataclass(frozen=True)
class FlowSignature:
    source_kind: str
    transforms: tuple[str, ...] = field(default_factory=tuple)
    sanitizers: tuple[str, ...] = field(default_factory=tuple)
    sink_kind: str = "unknown"

    def serialize(self) -> str:
        tx = ",".join(self.transforms) or "none"
        sn = ",".join(self.sanitizers) or "none"
        return f"{self.source_kind} -> [{tx}] -> sanitizers:[{sn}] -> {self.sink_kind}"


_SOURCE_MAP: list[tuple[str, re.Pattern[str]]] = [
    ("http.input", re.compile(r"\b(request\.(?:args|form|json|values|params|headers|data)|req\.(?:query|params|body|headers)|getParameter|r\.URL\.Query)\b", re.I)),
    ("env.input", re.compile(r"\b(os\.environ|getenv|process\.env|sys\.argv|input\()\b", re.I)),
    ("file.input", re.compile(r"\b(readFile|readlines|read\()\b", re.I)),
]

_TRANSFORM_MAP: list[tuple[str, re.Pattern[str]]] = [
    ("str.interpolate", re.compile(r"""(?:f['"][^'"]*\{|`[^`]*\$\{|\.format\s*\(|%\s*\(|\+\s*[A-Za-z_])""", re.I)),
    ("decode", re.compile(r"\b(base64|b64decode|unquote|json\.loads|JSON\.parse)\b", re.I)),
]

_SANITIZER_MAP: list[tuple[str, re.Pattern[str]]] = [
    ("sql.parameterized", re.compile(r"(?:execute\s*\([^,]+,\s*(?:\(|\[|%s|\?)|PreparedStatement|filter_by)", re.I)),
    ("html.escape", re.compile(r"\b(html\.escape|DOMPurify\.sanitize|bleach\.clean|textContent)\b", re.I)),
    ("path.canonical", re.compile(r"\b(os\.path\.realpath|os\.path\.abspath|is_relative_to|Path\.resolve)\b", re.I)),
    ("shell.safe", re.compile(r"\b(shlex\.quote|shell\s*=\s*False)\b", re.I)),
]

_SINK_MAP: list[tuple[str, re.Pattern[str]]] = [
    ("db.execute", re.compile(r"\b(cursor\.execute|db\.execute|\.execute|\.raw|\.query|createQuery|Statement\.execute)\b", re.I)),
    ("shell.exec", re.compile(r"\b(os\.system|subprocess\.(?:run|call|Popen|check_output)|shell_exec|popen|exec\(|eval\()\b", re.I)),
    ("deser.load", re.compile(r"\b(pickle\.loads|cPickle\.loads|yaml\.load|ObjectInputStream|unserialize)\b", re.I)),
    ("dom.write", re.compile(r"(?:\.innerHTML|\.outerHTML|document\.write)", re.I)),
    ("fs.open", re.compile(r"\b(open|fs\.readFile|fs\.readFileSync|send_file)\b", re.I)),
    ("http.egress", re.compile(r"\b(requests\.(?:get|post)|httpx\.(?:get|post)|urllib\.request|fetch)\b", re.I)),
]


def extract_flow_signature(code: str) -> FlowSignature:
    sources = [name for name, pat in _SOURCE_MAP if pat.search(code)]
    transforms = tuple(name for name, pat in _TRANSFORM_MAP if pat.search(code))
    sanitizers = tuple(name for name, pat in _SANITIZER_MAP if pat.search(code))
    sinks = [name for name, pat in _SINK_MAP if pat.search(code)]

    return FlowSignature(
        source_kind=sources[0] if sources else "param.arg",
        transforms=transforms,
        sanitizers=sanitizers,
        sink_kind=sinks[0] if sinks else "unknown",
    )


def semantic_flow_similarity(sig_a: FlowSignature, sig_b: FlowSignature) -> float:
    """Computes semantic flow similarity in [0, 1] honoring sink & sanitizer agreement."""
    if sig_a.sink_kind == "unknown" or sig_b.sink_kind == "unknown":
        return 0.0
    if sig_a.sink_kind != sig_b.sink_kind:
        return 0.0

    # Different sanitizer presence dramatically lowers variant likelihood
    if bool(sig_a.sanitizers) != bool(sig_b.sanitizers):
        return 0.2

    if sig_a == sig_b:
        return 1.0

    score = 0.55  # Same sink + same sanitizer state
    if sig_a.source_kind == sig_b.source_kind:
        score += 0.25
    elif "input" in sig_a.source_kind and "input" in sig_b.source_kind:
        score += 0.15

    tx_a, tx_b = set(sig_a.transforms), set(sig_b.transforms)
    if tx_a == tx_b:
        score += 0.20
    elif tx_a & tx_b:
        score += 0.12

    return round(min(score, 1.0), 4)
