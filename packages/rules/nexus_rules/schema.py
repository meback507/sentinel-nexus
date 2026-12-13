"""Typed Nexus rule schema and Semgrep-compatible YAML compiler (Spec Section 3 & 9)."""

from __future__ import annotations

from typing import Any, Dict, List, Optional

import yaml
from pydantic import BaseModel, Field


class NexusRule(BaseModel):
    id: str
    name: str
    type: str = "sast"
    severity: str = "HIGH"
    languages: List[str] = Field(default_factory=lambda: ["python"])
    cwe: str = "CWE-699"
    standards: List[str] = Field(default_factory=list)
    regex: Optional[str] = None
    semgrep_pattern: Optional[str] = None
    description: str = ""
    remediation: str = ""
    positive_snippets: List[str] = Field(default_factory=list)
    negative_snippets: List[str] = Field(default_factory=list)
    is_active: bool = True


def compile_to_semgrep_yaml(rules: List[NexusRule | Dict[str, Any]]) -> str:
    """Compiles Nexus rules into Semgrep CE compatible YAML rules."""
    sev_map = {"CRITICAL": "ERROR", "HIGH": "ERROR", "MEDIUM": "WARNING", "LOW": "INFO"}
    compiled: List[Dict[str, Any]] = []
    for item in rules:
        r = item.model_dump() if isinstance(item, NexusRule) else dict(item)
        entry: Dict[str, Any] = {
            "id": r.get("id", "NEXUS-CUSTOM"),
            "languages": r.get("languages") or ["python"],
            "severity": sev_map.get(str(r.get("severity", "HIGH")).upper(), "WARNING"),
            "message": r.get("description") or r.get("name", "Security policy match"),
            "metadata": {
                "cwe": r.get("cwe", "CWE-699"),
                "standards": r.get("standards", []),
                "remediation": r.get("remediation", ""),
            },
        }
        if r.get("semgrep_pattern"):
            entry["pattern"] = r["semgrep_pattern"]
        elif r.get("regex"):
            entry["pattern-regex"] = r["regex"]
        else:
            entry["pattern-regex"] = r"\bTODO\b"
        compiled.append(entry)
    return yaml.safe_dump({"rules": compiled}, sort_keys=False)


def load_rule_pack(yaml_path: str) -> List[NexusRule]:
    with open(yaml_path, "r", encoding="utf-8") as f:
        data = yaml.safe_load(f) or {}
    raw = data.get("rules", []) if isinstance(data, dict) else (data if isinstance(data, list) else [])
    parsed: List[NexusRule] = []
    for r in raw:
        if not isinstance(r, dict) or "id" not in r or "name" not in r:
            continue
        item = dict(r)
        if not item.get("regex") and item.get("pattern"):
            item["regex"] = item["pattern"]
        if not item.get("standards") and item.get("tags"):
            item["standards"] = [str(t) for t in item["tags"]]
        parsed.append(NexusRule(**item))
    return parsed
