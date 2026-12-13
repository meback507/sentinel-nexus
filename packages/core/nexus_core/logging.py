"""Structured JSON logging with automatic credential/secret masking."""

from __future__ import annotations

import json
import logging
import re
from datetime import datetime, timezone
from typing import Any

_SECRET_PATTERNS = [
    re.compile(r"(Bearer\s+)[A-Za-z0-9\-._~+/]+=*", re.IGNORECASE),
    re.compile(r"(Token\s+token=)[^\s\"']+", re.IGNORECASE),
    re.compile(r"\b(AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}\b"),
    re.compile(r"\b(gh[pousr]_[A-Za-z0-9_]{12,}|github_pat_[A-Za-z0-9_]{20,})\b"),
    re.compile(r"\b(glpat-[A-Za-z0-9_\-]{12,})\b"),
    re.compile(r"\b(sk-(?:ant-|proj-)?[A-Za-z0-9_\-]{16,})\b"),
    re.compile(r"((?:postgres(?:ql)?|mysql|redis|mongodb(?:\+srv)?|https?)://[^:\s]+:)([^@\s]+)(@)", re.IGNORECASE),
]


def mask_secrets(text: str) -> str:
    if not text:
        return text
    masked = text
    masked = _SECRET_PATTERNS[0].sub(r"\1[REDACTED]", masked)
    masked = _SECRET_PATTERNS[1].sub(r"\1[REDACTED]", masked)
    for pat in _SECRET_PATTERNS[2:6]:
        masked = pat.sub("[REDACTED_SECRET]", masked)
    masked = _SECRET_PATTERNS[6].sub(r"\1[REDACTED]\3", masked)
    return masked


class SecretMaskingFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, Any] = {
            "ts": datetime.now(timezone.utc).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "message": mask_secrets(record.getMessage()),
        }
        if record.exc_info:
            payload["exc"] = mask_secrets(self.formatException(record.exc_info))
        return json.dumps(payload)


def configure_logging(level: int = logging.INFO) -> None:
    handler = logging.StreamHandler()
    handler.setFormatter(SecretMaskingFormatter())
    root = logging.getLogger("nexus")
    root.setLevel(level)
    if not root.handlers:
        root.addHandler(handler)
