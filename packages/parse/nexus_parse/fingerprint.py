"""Stable finding fingerprinting (Spec Section 8).

Fingerprint rule:
    sha256(project_id | rule_id | normalized_ast_hash_of_enclosing_statement | sink_symbol)
Survives whitespace reformatting, comment edits, and line shifts so triage decisions
persist across scans.
"""

from __future__ import annotations

import hashlib
from typing import Optional

from .ast_parser import normalized_statement_hash


def compute_snippet_hash(snippet: str) -> str:
    norm = " ".join((snippet or "").split())
    return hashlib.sha256(norm.encode("utf-8")).hexdigest()[:24]


def compute_finding_fingerprint(
    *,
    project_id: str,
    rule_id: str,
    file_path: str,
    language: Optional[str] = None,
    code_content: Optional[str] = None,
    snippet: str = "",
    line_start: int = 1,
    line_end: int = 1,
    sink_symbol: str = "",
    package_name: Optional[str] = None,
    cve_id: Optional[str] = None,
) -> str:
    norm_path = (file_path or "").strip().replace("\\", "/")

    if package_name or cve_id:
        pkg = (package_name or "").strip().lower()
        cve = (cve_id or rule_id or "").strip().upper()
        raw = f"{project_id}|{rule_id}|{norm_path}|{pkg}|{cve}"
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:32]

    if code_content:
        stmt_hash = normalized_statement_hash(
            code_content,
            line_start=line_start,
            line_end=line_end,
            language=language or "python",
        )
    else:
        stmt_hash = normalized_statement_hash(
            snippet or norm_path,
            line_start=1,
            line_end=max(1, len((snippet or "").splitlines())),
            language=language or "python",
        )

    sink = (sink_symbol or norm_path).strip().lower()
    raw = f"{project_id}|{rule_id}|{norm_path}|{stmt_hash}|{sink}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:32]
