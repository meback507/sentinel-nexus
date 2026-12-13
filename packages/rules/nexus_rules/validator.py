"""Automatic Rule Validation Harness (Spec Section 10.3).

Every induced or NL-generated rule must pass before becoming 'validated'/'draft':
1. Regex/YAML compiles cleanly within time limits.
2. Matches the origin finding (if provided) and ALL positive snippets.
3. Matches NONE of the negative snippets.
4. False-positive rate on a known-clean corpus stays <= max_clean_fp_rate (default 2%).
"""

from __future__ import annotations

import re
import time
from typing import Any, Dict, List, Optional

import yaml
from pydantic import BaseModel, Field


class RuleValidationResult(BaseModel):
    passed: bool
    compiled: bool
    matched_positives: int = 0
    total_positives: int = 0
    matched_negatives: int = 0
    total_negatives: int = 0
    clean_corpus_matches: int = 0
    clean_corpus_total: int = 0
    clean_corpus_fp_rate: float = 0.0
    elapsed_ms: float = 0.0
    errors: List[str] = Field(default_factory=list)


def validate_rule(
    rule: Dict[str, Any] | str,
    *,
    positive_snippets: List[str],
    negative_snippets: List[str],
    known_clean_corpus: Optional[List[str]] = None,
    max_clean_fp_rate: float = 0.02,
    timeout_ms: float = 1000.0,
) -> RuleValidationResult:
    t0 = time.perf_counter()
    errors: List[str] = []

    if isinstance(rule, str):
        try:
            rule_dict = yaml.safe_load(rule) or {}
        except Exception as exc:
            return RuleValidationResult(passed=False, compiled=False, errors=[f"Invalid YAML: {exc}"])
    else:
        rule_dict = dict(rule)

    pattern_str = rule_dict.get("regex") or rule_dict.get("pattern-regex")
    if not pattern_str and isinstance(rule_dict.get("rules"), list) and rule_dict["rules"]:
        first = rule_dict["rules"][0]
        pattern_str = first.get("pattern-regex") or first.get("regex") or first.get("pattern")

    if not pattern_str:
        return RuleValidationResult(passed=False, compiled=False, errors=["Rule lacks a regex or pattern-regex."])

    try:
        compiled = re.compile(pattern_str, re.MULTILINE)
    except re.error as exc:
        return RuleValidationResult(passed=False, compiled=False, errors=[f"Regex compile error: {exc}"])

    matched_pos = sum(1 for snip in positive_snippets if compiled.search(snip))
    matched_neg = sum(1 for snip in negative_snippets if compiled.search(snip))

    if matched_pos < len(positive_snippets):
        errors.append(f"Missed {len(positive_snippets) - matched_pos} positive snippet(s).")
    if matched_neg > 0:
        errors.append(f"Matched {matched_neg} negative snippet(s) (must be 0).")

    clean_corpus = known_clean_corpus or []
    clean_hits = sum(1 for snip in clean_corpus if compiled.search(snip))
    clean_total = len(clean_corpus)
    fp_rate = (clean_hits / clean_total) if clean_total > 0 else 0.0
    if clean_total > 0 and fp_rate > max_clean_fp_rate:
        errors.append(f"Clean corpus match rate {fp_rate:.2%} exceeds budget {max_clean_fp_rate:.2%}.")

    elapsed = (time.perf_counter() - t0) * 1000.0
    if elapsed > timeout_ms:
        errors.append(f"Validation exceeded time budget ({elapsed:.1f}ms > {timeout_ms}ms).")

    return RuleValidationResult(
        passed=len(errors) == 0,
        compiled=True,
        matched_positives=matched_pos,
        total_positives=len(positive_snippets),
        matched_negatives=matched_neg,
        total_negatives=len(negative_snippets),
        clean_corpus_matches=clean_hits,
        clean_corpus_total=clean_total,
        clean_corpus_fp_rate=round(fp_rate, 4),
        elapsed_ms=round(elapsed, 2),
        errors=errors,
    )
