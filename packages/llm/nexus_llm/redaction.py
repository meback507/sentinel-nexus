"""Secret & PII redaction with local reversible placeholder mapping (Section 13.2)."""

from __future__ import annotations

import re
from dataclasses import dataclass, field

_REDACT_RULES: list[tuple[str, re.Pattern[str]]] = [
    ("AWS_KEY", re.compile(r"\b(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}\b")),
    ("GITHUB_PAT", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9_]{36,255}|github_pat_[0-9a-zA-Z_]{40,})\b")),
    ("GITLAB_PAT", re.compile(r"\bglpat-[0-9a-zA-Z_\-]{20,255}\b")),
    ("AI_API_KEY", re.compile(r"\bsk-(?:ant-|proj-)?[a-zA-Z0-9_\-]{20,128}\b")),
    ("GCP_API_KEY", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b")),
    ("STRIPE_KEY", re.compile(r"\b(?:sk|rk)_live_[0-9a-zA-Z]{24,99}\b")),
    ("JWT", re.compile(r"\bey[A-Za-z0-9\-_=]+\.[A-Za-z0-9\-_=]+\.[A-Za-z0-9\-_.+/=]*\b")),
    ("PRIVATE_KEY", re.compile(r"-----BEGIN [A-Z0-9_ ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9_ ]*PRIVATE KEY-----")),
    ("DB_URI", re.compile(r"\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp)://[^:\s]+:[^@\s]+@[^\s'\"]+")),
    ("SLACK_WEBHOOK", re.compile(r"https://hooks\.slack\.com/services/T[0-9A-Z]+/B[0-9A-Z]+/[0-9A-Za-z]+")),
]

_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b")


@dataclass
class RedactionResult:
    redacted_text: str
    placeholder_map: dict[str, str] = field(default_factory=dict)
    redacted_count: int = 0


class SecretRedactor:
    """Replaces credentials and optional PII with reversible tokens before sending to any LLM."""

    @classmethod
    def redact(cls, text: str, *, redact_pii: bool = False) -> RedactionResult:
        if not text:
            return RedactionResult(redacted_text="")

        out = text
        mapping: dict[str, str] = {}
        counter = 0

        for label, pattern in _REDACT_RULES:
            def _sub(match: re.Match[str], lbl: str = label) -> str:
                nonlocal counter
                counter += 1
                placeholder = f"<<REDACTED_{lbl}_{counter}>>"
                mapping[placeholder] = match.group(0)
                return placeholder

            out = pattern.sub(_sub, out)

        if redact_pii:
            def _sub_email(match: re.Match[str]) -> str:
                nonlocal counter
                counter += 1
                placeholder = f"<<REDACTED_EMAIL_{counter}>>"
                mapping[placeholder] = match.group(0)
                return placeholder

            out = _EMAIL_RE.sub(_sub_email, out)

        return RedactionResult(redacted_text=out, placeholder_map=mapping, redacted_count=counter)

    @classmethod
    def restore(cls, text: str, placeholder_map: dict[str, str]) -> str:
        restored = text
        for placeholder, original in placeholder_map.items():
            restored = restored.replace(placeholder, original)
        return restored
