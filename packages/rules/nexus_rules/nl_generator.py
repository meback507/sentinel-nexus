"""Natural Language to SAST & SCA Rule Generator (migrated from backend/rules/nl_rule_generator.py)."""

from __future__ import annotations

import re
import uuid
from typing import Any, Dict, List, Optional

import yaml

from nexus_llm.gateway import LLMService
from nexus_reports.taxonomy import map_finding_to_standards
from .validator import validate_rule


class SemanticConceptMatch:
    def __init__(
        self,
        name: str,
        cwe: str,
        severity: str,
        regex: str,
        remediation: str,
        standards: List[str],
        sample_trigger_code: str,
        languages: Optional[List[str]] = None,
        rule_category: str = "sast",
    ):
        self.name = name
        self.cwe = cwe
        self.severity = severity
        self.regex = regex
        self.remediation = remediation
        self.standards = standards
        self.sample_trigger_code = sample_trigger_code
        self.languages = languages
        self.rule_category = rule_category


class SemanticRuleParser:
    DIV_MOD_OPS = {"divide", "divided", "dividing", "division", "div", "modulo", "mod", "remainder", "/", "//", "%"}
    ZERO_OPERANDS = {"zero", "0", "0.0", "0x0", "nil", "null", "none"}
    FLOAT_TYPES = {"float", "floating", "double", "float32", "float64"}
    EQUALITY_OPS = {"equal", "equals", "equality", "==", "!=", "comparing", "comparison", "exact"}
    STOPWORDS = {
        "anything", "nothing", "everything", "something", "any", "all", "each", "every",
        "is", "are", "was", "were", "be", "been", "being", "not", "no", "nor",
        "possible", "impossible", "allowed", "disallowed", "permitted", "forbidden",
        "should", "must", "can", "cannot", "could", "would", "shall", "might",
        "to", "the", "a", "an", "of", "in", "for", "on", "with", "by", "from", "at", "as",
        "into", "through", "during", "before", "after", "above", "below", "under",
        "detect", "flag", "rule", "code", "file", "find", "check", "ensure", "prohibit",
        "disallow", "ban", "prevent", "avoid", "look", "search", "warn", "fail", "pass",
        "when", "where", "why", "how", "what", "which", "who", "whom", "this", "that",
        "done", "does", "do", "doing", "did", "used", "uses", "using", "occurs", "occur",
        "happens", "happen", "divide", "divided", "dividing", "division", "div", "modulo", "mod",
    }

    @classmethod
    def parse_languages(cls, prompt_lower: str) -> List[str]:
        languages = []
        if "python" in prompt_lower or ".py" in prompt_lower:
            languages.append("python")
        if "javascript" in prompt_lower or "js" in prompt_lower or "node" in prompt_lower:
            languages.append("javascript")
        if "typescript" in prompt_lower or "ts" in prompt_lower:
            languages.append("typescript")
        if "c++" in prompt_lower or "cpp" in prompt_lower:
            languages.append("cpp")
        if " c " in prompt_lower or prompt_lower.startswith("c ") or prompt_lower.endswith(" c") or "misra" in prompt_lower:
            languages.append("c")
            if "cpp" not in languages:
                languages.append("cpp")
        if "java" in prompt_lower and "javascript" not in prompt_lower:
            languages.append("java")
        if "go" in prompt_lower or "golang" in prompt_lower:
            languages.append("go")
        if "csharp" in prompt_lower or "c#" in prompt_lower or ".net" in prompt_lower:
            languages.append("csharp")
        return languages or ["python", "javascript", "typescript", "c", "cpp", "java", "go"]

    @classmethod
    def parse(cls, original_prompt: str, target_ecosystem: str = "auto") -> SemanticConceptMatch:
        prompt_lower = original_prompt.strip().lower()
        tokens = set(re.findall(r"[a-zA-Z0-9_\.\/%]+", prompt_lower))
        languages = cls.parse_languages(prompt_lower)

        has_div_op = bool(tokens & cls.DIV_MOD_OPS) or any(op in prompt_lower for op in ["/ 0", "/0", "% 0", "%0", "div 0", "/ 2", "/2", "% 2", "%2"])
        div_match = re.search(r"(?:(?:divid(?:e|ed|ing)|division|div|modulo|mod)\s+(?:by\s+)?|[/]{1,2}\s*|%\s*)([a-zA-Z0-9_\.]+)", prompt_lower)
        target_operand = div_match.group(1).lower() if div_match else None
        has_zero = bool(tokens & cls.ZERO_OPERANDS) or bool(re.search(r"\b0+(?:\.0*)?\b", prompt_lower)) or (target_operand in cls.ZERO_OPERANDS if target_operand else False)

        if has_div_op:
            if has_zero:
                return SemanticConceptMatch(
                    name="Prohibit Division or Modulo by Zero (CWE-369)",
                    cwe="CWE-369",
                    severity="HIGH",
                    regex=r"""(?:[/]{1,2}|%|\b(?:div|mod)\b)\s*(?:\(\s*0+(?:\.0*)?(?:[xX]0+)?\s*\)|0+(?:\.0*)?(?:[xX]0+)?\b)""",
                    remediation="Ensure denominator/divisor is validated for non-zero before division.",
                    standards=["CWE-369", "ISO-27001:A.8.28", "MISRA C:2012 Rule 12.4", "CERT:NUM52-J"],
                    sample_trigger_code="def calculate_ratio(total):\n    return total / 0\n",
                    languages=languages,
                )
            if target_operand and target_operand not in cls.STOPWORDS:
                esc_op = re.escape(target_operand)
                return SemanticConceptMatch(
                    name=f"Detect Division or Modulo by {target_operand}",
                    cwe="CWE-682",
                    severity="MEDIUM",
                    regex=rf"""(?:[/]{{1,2}}|%|\b(?:div|mod)\b)\s*(?:\(\s*{esc_op}(?:\.0*)?\s*\)|{esc_op}(?:\.0*)?\b)""",
                    remediation=f"Validate division or modulo by {target_operand}.",
                    standards=["CWE-682", "ISO-27001:A.8.28"],
                    sample_trigger_code=f"def calculate_ratio(val):\n    return val / {target_operand}\n",
                    languages=languages,
                )
            return SemanticConceptMatch(
                name="Detect Division or Modulo Operations",
                cwe="CWE-682",
                severity="MEDIUM",
                regex=r"""(?:[/]{1,2}|%|\b(?:div|mod)\b)\s*(?:\(\s*[a-zA-Z0-9_\.]+\s*\)|[a-zA-Z0-9_\.]+\b)""",
                remediation="Validate boundary conditions for division/modulo.",
                standards=["CWE-682", "ISO-27001:A.8.28"],
                sample_trigger_code="def calculate_ratio(total, count):\n    return total / count\n",
                languages=languages,
            )

        if bool(tokens & cls.FLOAT_TYPES) and (bool(tokens & cls.EQUALITY_OPS) or "==" in prompt_lower):
            return SemanticConceptMatch(
                name="Avoid Strict Floating-Point Equality Comparison (CWE-1077)",
                cwe="CWE-1077",
                severity="MEDIUM",
                regex=r"""\b(?:float|double)\b.*==|==\s*[-+]?[0-9]+\.[0-9]+""",
                remediation="Compare floating point values using an epsilon threshold tolerance.",
                standards=["CWE-1077", "MISRA C:2012 Rule 12.1"],
                sample_trigger_code="if sensor_reading == 36.6:\n    return True\n",
                languages=languages,
            )

        cfg_match = re.search(r"\b([a-zA-Z_][a-zA-Z0-9_]*)(?:\s+mode)?\s*(?:=|is|to|set to|\s+)?\s*(true|false|0|1|none|null|enabled|disabled)\b", prompt_lower)
        if cfg_match:
            var_name, target_val = cfg_match.group(1), cfg_match.group(2)
            val_regex = r"""(?:True|true|1|'true'|"true")""" if target_val in ["true", "enabled", "1"] else r"""(?:False|false|0|None|null|'false'|"false")"""
            sample_val = "True" if target_val in ["true", "enabled", "1"] else "False"
            cwe = "CWE-489" if "debug" in var_name.lower() else ("CWE-295" if any(k in var_name.lower() for k in ["ssl", "tls", "cert", "verify"]) else "CWE-16")
            return SemanticConceptMatch(
                name=f"Detect Insecure Configuration ({var_name})",
                cwe=cwe,
                severity="CRITICAL" if cwe == "CWE-295" else "HIGH",
                regex=rf"""(?i)\b{re.escape(var_name)}\s*[:=]\s*{val_regex}\b""",
                remediation=f"Ensure '{var_name}' is configured securely for production.",
                standards=[cwe, "ISO-27001:A.8.28"],
                sample_trigger_code=f"{var_name} = {sample_val}\n",
                languages=languages,
            )

        if any(k in prompt_lower for k in ["malloc", "free", "calloc", "realloc", "heap memory", "dynamic memory", "misra", "autosar"]):
            return SemanticConceptMatch(
                name="MISRA C:2012 / ISO-26262: Prohibit Dynamic Heap Memory",
                cwe="CWE-401",
                severity="HIGH",
                regex=r"""\b(?:malloc|calloc|realloc|free)\s*\(""",
                remediation="Allocate fixed static buffers during initialization.",
                standards=["ISO-26262-6:ASIL-D", "MISRA C:2012 Rule 21.3", "AUTOSAR C++14 Rule A18-5-2"],
                sample_trigger_code="void* buf = malloc(1024);\n",
                languages=["c", "cpp"],
            )

        if any(k in prompt_lower for k in ["sql", "sqli", "database query", "select from", "cursor.execute"]):
            return SemanticConceptMatch(
                name="Detect SQL Injection via String Concatenation",
                cwe="CWE-89",
                severity="CRITICAL",
                regex=r"""(?i)(?:execute|raw|query)\s*\(\s*(?:f['"].*SELECT|['"].*SELECT.*['"]\s*\+)""",
                remediation="Use parameterized queries with bind variables.",
                standards=["CWE-89", "ISO-27001:A.8.28", "OWASP:A03:2021"],
                sample_trigger_code='cursor.execute(f"SELECT * FROM users WHERE id = {user_id}")\n',
                languages=languages,
            )

        if re.search(r"\b(?:eval|exec)\b(?!\.execute)|\b(?:eval|exec|system|popen)\s*\(|dynamic execution|command execution", prompt_lower):
            return SemanticConceptMatch(
                name="Detect Dynamic Code Evaluation via eval/exec",
                cwe="CWE-95",
                severity="CRITICAL",
                regex=r"""\b(?:eval|exec|system|popen)\s*\(""",
                remediation="Avoid eval() or exec() with untrusted inputs.",
                standards=["CWE-95", "ISO-27001:A.8.28", "OWASP:A03:2021"],
                sample_trigger_code="result = eval(user_input)\n",
                languages=languages,
            )

        if any(k in prompt_lower for k in ["pickle", "unserialize", "deserialization", "yaml.load"]):
            return SemanticConceptMatch(
                name="Detect Insecure Object Deserialization",
                cwe="CWE-502",
                severity="CRITICAL",
                regex=r"""(?i)(?:pickle\.loads|yaml\.load\s*\([^\)]*(?!SafeLoader))""",
                remediation="Use json.loads or yaml.safe_load.",
                standards=["CWE-502", "ISO-27001:A.8.28", "OWASP:A08:2021"],
                sample_trigger_code="data = pickle.loads(untrusted_payload)\n",
                languages=["python"],
            )

        if any(k in prompt_lower for k in ["secret", "token", "password", "key", "credential", "api_key", "bearer"]):
            return SemanticConceptMatch(
                name="Detect Hardcoded Secret or Token",
                cwe="CWE-798",
                severity="HIGH",
                regex=r"""(?i)(?:bearer|token|secret|password|api_key|client_secret)\s*[:=]\s*['"][a-zA-Z0-9_\-\.]{12,}['"]""",
                remediation="Store secrets in Vault or environment variables.",
                standards=["CWE-798", "ISO-27001:A.8.12", "NIST-SSDF:PW.4.1", "OWASP:A07:2021"],
                sample_trigger_code='api_key = "ghp_98472938472983749283749823"\n',
                languages=languages,
            )

        if any(k in prompt_lower for k in ["math.random", "rand", "random", "prng", "crypto"]):
            return SemanticConceptMatch(
                name="Detect Insecure Pseudo-Random Number Generator",
                cwe="CWE-330",
                severity="MEDIUM",
                regex=r"""\b(?:Math\.random\(\)|rand\(\)|random\.random\(\))""",
                remediation="Use CSPRNGs (secrets module / crypto.getRandomValues).",
                standards=["CWE-330", "ISO-27001:A.8.24"],
                sample_trigger_code="token = Math.random();\n",
                languages=languages,
            )

        if any(k in prompt_lower for k in ["http://", "unencrypted", "cleartext"]):
            return SemanticConceptMatch(
                name="Detect Insecure Cleartext HTTP URLs",
                cwe="CWE-319",
                severity="MEDIUM",
                regex=r"""['"]http:\/\/[a-zA-Z0-9\.\-]+['"]""",
                remediation="Enforce HTTPS with TLS 1.3.",
                standards=["CWE-319", "ISO-27001:A.8.24"],
                sample_trigger_code='api_endpoint = "http://api.internal.service/data"\n',
                languages=languages,
            )

        func_match = re.search(r"\b([a-zA-Z_][a-zA-Z0-9_]{2,})\s*\(\s*\)", prompt_lower)
        if func_match:
            target_func = func_match.group(1)
            return SemanticConceptMatch(
                name=f"Detect Calls to {target_func}()",
                cwe="CWE-676",
                severity="MEDIUM",
                regex=rf"""\b{re.escape(target_func)}\s*\(""",
                remediation=f"Review use of '{target_func}()'.",
                standards=["CWE-676", "ISO-27001:A.8.28"],
                sample_trigger_code=f"{target_func}()\n",
                languages=languages,
            )

        candidate_words = [w for w in re.findall(r"[a-zA-Z0-9_]{3,}", prompt_lower) if w not in cls.STOPWORDS]
        if candidate_words:
            tw = candidate_words[0]
            return SemanticConceptMatch(
                name=f"Detect Occurrences of '{tw}'",
                cwe="CWE-699",
                severity="MEDIUM",
                regex=rf"""\b{re.escape(tw)}\b""",
                remediation="Ensure code conforms to security policy.",
                standards=map_finding_to_standards("CWE-699", tw),
                sample_trigger_code=f"result = process_{tw}()\n",
                languages=languages,
            )

        return SemanticConceptMatch(
            name="Detect Unresolved Security Annotations",
            cwe="CWE-546",
            severity="MEDIUM",
            regex=r"""(?i)(?:TODO|FIXME|HACK):?\s*security""",
            remediation="Resolve security TODO annotations before release.",
            standards=["CWE-546", "ISO-27001:A.8.28"],
            sample_trigger_code="# TODO: security review required\n",
            languages=languages,
        )


class NLRuleGenerator:
    @classmethod
    def generate_from_text(
        cls,
        human_prompt: str,
        target_ecosystem: str = "auto",
        project_id: Optional[str] = None,
        project_name: Optional[str] = None,
    ) -> Dict[str, Any]:
        try:
            llm_res = LLMService.generate_rule(human_prompt, target_ecosystem)
            if llm_res and isinstance(llm_res, dict) and llm_res.get("regex"):
                rule = dict(llm_res)
                rule.setdefault("id", f"RULE-{uuid.uuid4().hex[:6].upper()}")
                rule.setdefault("rule_category", rule.get("type", "sast"))
                rule["yaml_representation"] = yaml.dump(rule, sort_keys=False)
                if project_id:
                    rule["project_id"] = project_id
                    rule["project_name"] = project_name
                return rule
        except Exception:
            pass

        return cls._synthesize_core_rule(human_prompt, target_ecosystem, project_id=project_id, project_name=project_name)

    @classmethod
    def generate_rule(
        cls,
        human_prompt: str,
        target_ecosystem: str = "auto",
        project_id: Optional[str] = None,
        project_name: Optional[str] = None,
    ) -> Dict[str, Any]:
        return cls.generate_from_text(human_prompt, target_ecosystem=target_ecosystem, project_id=project_id, project_name=project_name)

    @classmethod
    def _synthesize_core_rule(
        cls,
        human_prompt: str,
        target_ecosystem: str = "auto",
        project_id: Optional[str] = None,
        project_name: Optional[str] = None,
    ) -> Dict[str, Any]:
        prompt = human_prompt.strip().lower()
        rule_id = f"RULE-{uuid.uuid4().hex[:6].upper()}"
        is_sca = any(k in prompt for k in ["dependency", "package", "library", "license", "npm", "pypi", "pom", "gpl", "agpl", "version"])
        if is_sca and not any(k in prompt for k in ["code", "function", "variable", "pointer", "/ 0", "div", "divided"]):
            return cls._synthesize_sca_rule(rule_id, human_prompt, prompt, target_ecosystem, project_id=project_id, project_name=project_name)
        return cls._synthesize_sast_rule(rule_id, human_prompt, target_ecosystem, project_id=project_id, project_name=project_name)

    @classmethod
    def _synthesize_sast_rule(
        cls,
        rule_id: str,
        original_prompt: str,
        target_ecosystem: str = "auto",
        project_id: Optional[str] = None,
        project_name: Optional[str] = None,
    ) -> Dict[str, Any]:
        parsed = SemanticRuleParser.parse(original_prompt, target_ecosystem)
        standards = parsed.standards if parsed.standards else map_finding_to_standards(parsed.cwe, parsed.name)
        rule_dict: Dict[str, Any] = {
            "id": rule_id,
            "name": parsed.name,
            "type": "sast_pattern",
            "rule_category": "sast",
            "nl_prompt": original_prompt,
            "languages": parsed.languages,
            "severity": parsed.severity,
            "cwe": parsed.cwe,
            "standards": standards,
            "regex": parsed.regex,
            "description": f"Custom rule generated from instruction: '{original_prompt}'.",
            "remediation": parsed.remediation,
            "sample_trigger_code": parsed.sample_trigger_code,
            "project_id": project_id,
            "project_name": project_name,
            "is_active": True,
        }
        val = validate_rule(rule_dict, positive_snippets=[parsed.sample_trigger_code], negative_snippets=["def healthy():\n    return 42\n"])
        rule_dict["validation"] = val.model_dump()
        rule_dict["yaml_representation"] = yaml.dump(rule_dict, sort_keys=False)
        return rule_dict

    @classmethod
    def _synthesize_sca_rule(
        cls,
        rule_id: str,
        original_prompt: str,
        prompt: str,
        target_ecosystem: str = "auto",
        project_id: Optional[str] = None,
        project_name: Optional[str] = None,
    ) -> Dict[str, Any]:
        license_match = re.search(r"\b(gpl-?[0-9\.]*|agpl-?[0-9\.]*|mit|apache-?[0-9\.]*|bsd)\b", prompt)
        banned_license = license_match.group(1).upper() if license_match else "AGPL-3.0"
        pkg_match = re.search(r"(?:dependency\s+package|package|library|dependency)\s+([a-zA-Z0-9_\-\./]+)", prompt)
        pkg_name = pkg_match.group(1) if pkg_match else "*"
        ver_match = re.search(r"(?:below|under|version|<|<=)\s*v?([0-9\.]+)", prompt)
        banned_ver = f"<{ver_match.group(1)}" if ver_match else "<4.17.21"
        rule_dict: Dict[str, Any] = {
            "id": rule_id,
            "name": f"SCA Policy: Restrict {pkg_name} / License {banned_license}",
            "type": "sca_policy",
            "rule_category": "sca",
            "nl_prompt": original_prompt,
            "ecosystem": "npm" if target_ecosystem == "auto" else target_ecosystem,
            "target_package": pkg_name,
            "banned_license": banned_license,
            "banned_version_range": banned_ver,
            "severity": "HIGH",
            "cwe": "CWE-1104",
            "standards": ["ISO-5230:LIC-02", "ISO-27001:A.8.25", "NIST-SSDF:PW.8"],
            "description": f"Restricts dependency '{pkg_name}' or license '{banned_license}'.",
            "remediation": "Substitute non-compliant or vulnerable packages.",
            "sample_trigger_code": f'{{"dependencies": {{"{pkg_name}": "4.17.20"}}}}' if pkg_name != "*" else '{"license": "AGPL-3.0"}',
            "project_id": project_id,
            "project_name": project_name,
            "is_active": True,
        }
        rule_dict["yaml_representation"] = yaml.dump(rule_dict, sort_keys=False)
        return rule_dict

    @classmethod
    def test_rule_against_code(cls, rule_yaml_or_dict: Any, sample_code: str, language: str = "python") -> Dict[str, Any]:
        if isinstance(rule_yaml_or_dict, str):
            try:
                rule = yaml.safe_load(rule_yaml_or_dict)
            except Exception as exc:
                return {"success": False, "error": f"Invalid YAML syntax: {exc}", "matches": []}
        else:
            rule = rule_yaml_or_dict

        pattern = rule.get("regex") if isinstance(rule, dict) else None
        if not pattern:
            return {"success": False, "error": "No valid regex pattern found in rule.", "matches": []}

        matches = []
        lines = sample_code.splitlines()
        try:
            compiled = re.compile(pattern, re.MULTILINE)
            for match in compiled.finditer(sample_code):
                line_no = sample_code.count("\n", 0, match.start()) + 1
                ctx_start = max(0, line_no - 2)
                ctx_end = min(len(lines), line_no + 2)
                ctx_lines = [f"{i+1:3d}{' > ' if i+1 == line_no else '   '}{lines[i]}" for i in range(ctx_start, ctx_end)]
                matches.append({"line": line_no, "matched_text": match.group(0), "snippet": "\n".join(ctx_lines)})
            return {
                "success": True,
                "matched_count": len(matches),
                "matches": matches,
                "rule_name": rule.get("name"),
                "severity": rule.get("severity"),
                "cwe": rule.get("cwe"),
                "violation_detected": len(matches) > 0,
            }
        except Exception as exc:
            return {"success": False, "error": str(exc), "matches": []}
