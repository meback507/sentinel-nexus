"""Rule Induction: convert a confirmed True Positive into a validated draft Semgrep-compatible rule."""

from __future__ import annotations

import uuid
from typing import Any, Dict, List, Optional

import yaml
from pydantic import BaseModel, Field

from nexus_core.models import CodeSlice, Finding, LLMPolicy, LLMRequest
from nexus_llm.gateway import DefaultLLMGateway
from nexus_llm.prompts import escape_untrusted_code, get_prompt_template
from nexus_rules.schema import compile_to_semgrep_yaml
from nexus_rules.validator import RuleValidationResult, validate_rule


class InducedRuleProposal(BaseModel):
    rule_id: str
    origin_finding_id: str
    language: str
    rule_yaml: str
    regex: str
    positive_snippets: List[str] = Field(default_factory=list)
    negative_snippets: List[str] = Field(default_factory=list)
    rationale: str
    status: str = "draft"
    validation: RuleValidationResult


def _deterministic_rule_induction(finding: Finding, code_slice: CodeSlice) -> Dict[str, Any]:
    cwe = (finding.cwe or "CWE-699").upper()
    lang = finding.language or "python"
    if "89" in cwe:
        regex = r"""(?i)(?:execute|raw|query)\s*\(\s*(?:f['"].*(?:SELECT|INSERT|UPDATE|DELETE).*\{|['"].*['"]\s*\+)"""
        pos = [
            'cur.execute(f"SELECT * FROM users WHERE id = {uid}")',
            'db.execute("SELECT * FROM orders WHERE id = " + oid)',
            'cursor.raw(f"DELETE FROM sessions WHERE tok = {t}")',
        ]
        neg = [
            'cur.execute("SELECT * FROM users WHERE id = %s", (uid,))',
            'db.execute("SELECT 1")',
            'session.query(User).filter(User.id == uid).first()',
        ]
        rationale = "Detects dynamic SQL string interpolation/concatenation passed into execution sinks."
    elif "78" in cwe:
        regex = r"""(?i)(?:os\.system|subprocess\.(?:call|Popen|run))\s*\([^)]*(?:f['"]|shell\s*=\s*True|\+)"""
        pos = [
            'os.system(f"ping {host}")',
            'subprocess.run("ls " + path, shell=True)',
            'subprocess.Popen(f"cat {fn}", shell=True)',
        ]
        neg = [
            'subprocess.run(["ping", "-c", "1", host], shell=False)',
            'subprocess.check_output(["ls", path])',
            'print("status ok")',
        ]
        rationale = "Detects shell command invocation with formatted strings or shell=True."
    elif "502" in cwe:
        regex = r"""(?i)(?:pickle\.loads|yaml\.load\s*\([^)]*(?!Loader=yaml\.SafeLoader))"""
        pos = [
            "data = pickle.loads(raw_bytes)",
            "cfg = yaml.load(stream)",
            "obj = pickle.loads(request.data)",
        ]
        neg = [
            "data = json.loads(raw_bytes)",
            "cfg = yaml.safe_load(stream)",
            "cfg = yaml.load(stream, Loader=yaml.SafeLoader)",
        ]
        rationale = "Detects unsafe deserialization via pickle.loads or yaml.load without SafeLoader."
    else:
        regex = r"""\b(?:eval|exec)\s*\("""
        pos = ["eval(expr)", "exec(stmt)", "res = eval(user_input)"]
        neg = ["ast.literal_eval(expr)", "json.loads(expr)", "print(expr)"]
        rationale = f"Generalized pattern induced from {finding.rule_id} ({cwe})."

    rule_id = f"IND-{uuid.uuid4().hex[:6].upper()}"
    semgrep_yaml = compile_to_semgrep_yaml([
        {
            "id": rule_id,
            "name": f"Induced rule from {finding.title}",
            "languages": [lang],
            "severity": finding.severity.value,
            "cwe": cwe,
            "regex": regex,
            "description": rationale,
            "remediation": finding.remediation or "Apply safe parameterized or validated alternative.",
        }
    ])
    return {
        "rule_id": rule_id,
        "regex": regex,
        "rule_yaml": semgrep_yaml,
        "positive_snippets": pos,
        "negative_snippets": neg,
        "rationale": rationale,
    }


def induce_rule_from_finding(
    finding: Finding,
    code_slice: CodeSlice,
    *,
    known_clean_corpus: Optional[List[str]] = None,
    llm_gateway: Optional[DefaultLLMGateway] = None,
    llm_policy: LLMPolicy = LLMPolicy.NONE,
) -> InducedRuleProposal:
    """Induces a rule from a confirmed finding and validates it against pos/neg + clean corpus."""
    draft: Optional[Dict[str, Any]] = None
    if llm_gateway and llm_policy != LLMPolicy.NONE:
        tpl = get_prompt_template("rule_induction.v1")
        resp = llm_gateway.complete(
            LLMRequest(
                template_id=tpl.id,
                template_version=tpl.version,
                system_prompt=tpl.system_prompt,
                user_prompt=tpl.user_template.format(
                    finding_meta=f"{finding.rule_id} ({finding.cwe}): {finding.title}",
                    numbered_lines=escape_untrusted_code(code_slice.render_numbered()),
                ),
                output_schema=tpl.output_schema,
                project_id=finding.project_id,
                scan_id=finding.scan_id,
                llm_policy=llm_policy,
            )
        )
        if resp.success and resp.content_json:
            cjson = resp.content_json
            try:
                parsed_y = yaml.safe_load(cjson["rule_yaml"]) or {}
                first_rule = parsed_y.get("rules", [{}])[0] if isinstance(parsed_y, dict) else {}
                regex = first_rule.get("pattern-regex") or first_rule.get("regex") or ""
                if regex:
                    draft = {
                        "rule_id": first_rule.get("id", f"IND-{uuid.uuid4().hex[:6].upper()}"),
                        "regex": regex,
                        "rule_yaml": cjson["rule_yaml"],
                        "positive_snippets": list(cjson.get("positive_snippets", [])),
                        "negative_snippets": list(cjson.get("negative_snippets", [])),
                        "rationale": str(cjson.get("rationale", "LLM-induced rule")),
                    }
            except Exception:
                draft = None

    if draft is None:
        draft = _deterministic_rule_induction(finding, code_slice)

    val = validate_rule(
        {"regex": draft["regex"]},
        positive_snippets=draft["positive_snippets"],
        negative_snippets=draft["negative_snippets"],
        known_clean_corpus=known_clean_corpus or [
            "def add(a, b):\n    return a + b\n",
            "logger.info('healthy service check')\n",
        ],
    )
    return InducedRuleProposal(
        rule_id=draft["rule_id"],
        origin_finding_id=finding.id,
        language=finding.language or "python",
        rule_yaml=draft["rule_yaml"],
        regex=draft["regex"],
        positive_snippets=draft["positive_snippets"],
        negative_snippets=draft["negative_snippets"],
        rationale=draft["rationale"],
        status="draft" if val.passed else "failed_validation",
        validation=val,
    )
