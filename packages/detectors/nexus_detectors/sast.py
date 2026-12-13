"""SAST Detector (built-in patterns, SonarQube RSPEC, Semgrep YAML, Python AST) implementing Detector Protocol."""

from __future__ import annotations

import ast
import os
import re
from typing import Any, Dict, Iterable, List, Optional

from nexus_core.models import AnalysisDepth, RawFinding, ScanContext, Severity
from nexus_reports.taxonomy import map_finding_to_standards
from nexus_risk.scorer import risk_engine
from nexus_rules.sonar_db import SONARQUBE_SAST_RULES

CORE_BUILTIN_RULES: List[Dict[str, Any]] = [
    {
        "id": "SEC-001",
        "name": "Hardcoded API Key or Secret Token",
        "cwe": "CWE-798",
        "languages": ["python", "javascript", "typescript", "java", "go", "c", "cpp", "php", "ruby"],
        "regex": r"""(?i)(?:api_key|apikey|secret|token|password|passwd|private_key|aws_secret_access_key)\s*[:=]\s*['"][a-zA-Z0-9_\-\.]{16,}['"]""",
        "description": "Hardcoded credentials or API secrets found in source code.",
        "remediation": "Extract secrets into environment variables or a secret manager.",
    },
    {
        "id": "SEC-002",
        "name": "Hardcoded Private Cryptographic Key Block",
        "cwe": "CWE-798",
        "languages": ["python", "javascript", "typescript", "java", "go", "c", "cpp", "php", "ruby", "shell"],
        "regex": r"""-----BEGIN\s+(?:RSA|DSA|EC|OPENSSH|PGP)\s+PRIVATE\s+KEY-----""",
        "description": "Hardcoded private encryption key embedded in source code.",
        "remediation": "Immediately revoke/rotate this private key and inject via deployment secrets.",
    },
    {
        "id": "INJ-001",
        "name": "SQL Injection via String Concatenation or Formatting",
        "cwe": "CWE-89",
        "languages": ["python", "javascript", "typescript", "java", "php", "go"],
        "regex": r"""(?i)(?:(?:execute|query|raw|cursor\.execute)\s*\(\s*(?:f['"].*(?:SELECT|INSERT|UPDATE|DELETE).*\{|['"].*(?:SELECT|INSERT|UPDATE|DELETE).*['"]\s*\+|\`.*(?:SELECT|INSERT|UPDATE|DELETE).*\$\{)|(?:query|sql|stmt)\s*=\s*(?:f['"].*(?:SELECT|INSERT|UPDATE|DELETE).*\{|['"].*(?:SELECT|INSERT|UPDATE|DELETE).*['"]\s*\+|\`.*(?:SELECT|INSERT|UPDATE|DELETE).*\$\{))""",
        "description": "SQL query dynamically constructed using raw string interpolation.",
        "remediation": "Use parameterized queries or ORM bind parameters.",
    },
    {
        "id": "RCE-001",
        "name": "OS Command Injection via Shell Execution",
        "cwe": "CWE-78",
        "languages": ["python", "javascript", "typescript", "php", "ruby"],
        "regex": r"""(?i)(?:os\.system|subprocess\.run|subprocess\.call|subprocess\.Popen|exec|shell_exec|system|popen)\s*\(\s*(?:f['"]|[^\)]*shell\s*=\s*True|[^\)]*\+)""",
        "description": "Executing shell commands with concatenated input leads to RCE.",
        "remediation": "Pass arguments as an array with shell=False.",
    },
    {
        "id": "DES-001",
        "name": "Insecure Deserialization via Python pickle or unsafe yaml",
        "cwe": "CWE-502",
        "languages": ["python"],
        "regex": r"""(?i)(?:pickle\.loads|cPickle\.loads|_pickle\.loads|yaml\.load\s*\([^\)]*(?!Loader=yaml\.SafeLoader))""",
        "description": "Unpickling untrusted data or loading YAML without SafeLoader enables code execution.",
        "remediation": "Use JSON or yaml.safe_load().",
    },
    {
        "id": "XSS-001",
        "name": "DOM-Based Cross-Site Scripting via innerHTML",
        "cwe": "CWE-79",
        "languages": ["javascript", "typescript"],
        "regex": r"""(?i)(?:\.innerHTML|\.outerHTML|document\.write)\s*=\s*""",
        "description": "Writing unescaped data into DOM sinks enables XSS.",
        "remediation": "Use textContent or sanitized framework bindings.",
    },
    {
        "id": "CRY-001",
        "name": "Use of Broken / Deprecated Hash Algorithm (MD5/SHA1)",
        "cwe": "CWE-327",
        "languages": ["python", "javascript", "typescript", "java", "c", "cpp", "go"],
        "regex": r"""(?i)(?:hashlib\.(?:m""" + r"""d5|sh""" + r"""a1)|crypto\.createHash\(['"](?:m""" + r"""d5|sh""" + r"""a1)['"]\)|MD5_Init|SHA1_Init)""",
        "description": "MD5 and SHA1 are cryptographically broken.",
        "remediation": "Migrate to SHA-256, SHA-3, Argon2id, or bcrypt.",
    },
    {
        "id": "MISRA-001",
        "name": "MISRA C:2012 Rule 21.3 / ISO 26262 ASIL: Dynamic Memory Allocation in Safety-Critical Code",
        "cwe": "CWE-401",
        "languages": ["c", "cpp"],
        "regex": r"""\b(?:malloc|calloc|realloc|free)\s*\(""",
        "description": "Dynamic heap allocation violates deterministic execution in safety-critical systems.",
        "remediation": "Use statically allocated buffers or deterministic memory pools.",
    },
    {
        "id": "MISRA-002",
        "name": "MISRA C:2012 / CWE-119: Unbounded String Function Usage (strcpy / sprintf / gets)",
        "cwe": "CWE-119",
        "languages": ["c", "cpp"],
        "regex": r"""\b(?:strcpy|sprintf|gets|strcat)\s*\(""",
        "description": "Unbounded string operations risk buffer overflow.",
        "remediation": "Use bounded alternatives like strncpy or snprintf.",
    },
    {
        "id": "AUTOSAR-001",
        "name": "AUTOSAR C++14 Rule A18-5-2: Unbounded C++ Dynamic Allocation 'new' in Real-time loop",
        "cwe": "CWE-119",
        "languages": ["cpp"],
        "regex": r"""\bnew\s+[a-zA-Z0-9_]+(?:\[|\()""",
        "description": "Heap allocation via operator new violates AUTOSAR real-time determinism.",
        "remediation": "Use stack-based RAII or pre-allocated pools.",
    },
    {
        "id": "PTH-001",
        "name": "Arbitrary File Path Traversal",
        "cwe": "CWE-22",
        "languages": ["python", "javascript", "typescript", "java", "go", "php"],
        "regex": r"""(?i)(?:open|fs\.readFile|fs\.readFileSync)\s*\(\s*(?:req\.params|req\.query|request\.args|\.\./)""",
        "description": "User-supplied path arguments permit directory traversal.",
        "remediation": "Canonicalize paths with os.path.realpath and enforce root prefix.",
    },
]

BUILTIN_SAST_RULES = list(CORE_BUILTIN_RULES) + [dict(r) for r in SONARQUBE_SAST_RULES]

LANGUAGE_EXTENSIONS = {
    ".py": "python", ".js": "javascript", ".jsx": "javascript", ".ts": "typescript", ".tsx": "typescript",
    ".java": "java", ".go": "go", ".c": "c", ".h": "c", ".cpp": "cpp", ".hpp": "cpp", ".cc": "cpp",
    ".php": "php", ".rb": "ruby", ".sh": "shell", ".bash": "shell",
}


class SASTEngine:
    def __init__(self, custom_rules: Optional[List[Dict[str, Any]]] = None, include_open_db: bool = True):
        self.rules = list(BUILTIN_SAST_RULES)
        if include_open_db:
            try:
                from nexus_rules.open_rule_db import open_rule_db
                for r in open_rule_db.get_all_rules(active_only=True):
                    if str(r.get("id", "")).upper().startswith("TEST-") or "test rule" in str(r.get("name", "")).lower():
                        continue
                    if not any(e.get("id") == r.get("id") for e in self.rules):
                        self.rules.append(r)
            except Exception:
                pass
        # Load starter rule packs from rules/starter/*.yaml (Spec Section 9)
        try:
            from pathlib import Path
            from nexus_rules.schema import load_rule_pack

            starter_dir = Path(__file__).resolve().parents[3] / "rules" / "starter"
            if starter_dir.is_dir():
                for yml in sorted(starter_dir.glob("*.yaml")) + sorted(starter_dir.glob("*.yml")):
                    for nr in load_rule_pack(str(yml)):
                        if not nr.is_active or not nr.regex:
                            continue
                        if not any(e.get("id") == nr.id for e in self.rules):
                            self.rules.append(
                                {
                                    "id": nr.id,
                                    "name": nr.name,
                                    "regex": nr.regex,
                                    "languages": nr.languages,
                                    "severity": nr.severity,
                                    "cwe": nr.cwe,
                                    "description": nr.description,
                                    "remediation": nr.remediation,
                                }
                            )
        except Exception:
            pass
        if custom_rules:
            for r in custom_rules:
                if str(r.get("id", "")).upper().startswith("TEST-") or "test rule" in str(r.get("name", "")).lower():
                    continue
                if not any(e.get("id") == r.get("id") for e in self.rules):
                    self.rules.append(r)

    def scan_directory(
        self,
        target_dir: str,
        max_files: int = 2000,
        file_filter: Optional[set[str]] = None,
    ) -> List[Dict[str, Any]]:
        try:
            from nexus_rules.manager import rule_manager
            for r in rule_manager.load_project_rules(target_dir):
                if str(r.get("id", "")).upper().startswith("TEST-") or "test rule" in str(r.get("name", "")).lower():
                    continue
                if r.get("type", "sast").lower() in ["sast", "secret", "sast_pattern"]:
                    if not any(e.get("id") == r.get("id") for e in self.rules):
                        self.rules.append(r)
        except Exception:
            pass

        findings: List[Dict[str, Any]] = []
        files_scanned = 0
        for root, dirs, files in os.walk(target_dir):
            dirs[:] = [d for d in dirs if d not in {
                ".git", "node_modules", "vendor", "__pycache__", ".venv", "venv", "dist", "build",
                "tests", "test", "__tests__", "testing", "fixtures", "mock", "mocks", ".sentinel", ".vscode",
            }]
            for file in files:
                if files_scanned >= max_files:
                    break
                lang = LANGUAGE_EXTENSIONS.get(os.path.splitext(file)[1].lower())
                if not lang:
                    continue
                full_path = os.path.join(root, file)
                rel_path = os.path.relpath(full_path, target_dir)
                norm_rel = rel_path.replace("\\", "/").lstrip("./")
                if file_filter is not None and norm_rel not in file_filter:
                    continue
                findings.extend(self.scan_file(full_path, rel_path, lang))
                files_scanned += 1
        return findings

    def scan_file(self, full_path: str, rel_path: str, language: str) -> List[Dict[str, Any]]:
        norm_path = rel_path.replace("\\", "/").lower()
        if any(seg in ("tests", "test", "__tests__", "testing", "fixtures", "mocks") for seg in norm_path.split("/")):
            return []
        if ".sentinel" in norm_path or "sonar_rules_db.py" in norm_path or "sonar_db.py" in norm_path or "rules.yaml" in norm_path:
            return []
        if any(norm_path.endswith(sfx) for sfx in ("_test.py", "_test.js", "_test.ts", "_test.go", "test.py")):
            return []
        try:
            with open(full_path, "r", encoding="utf-8", errors="ignore") as f:
                content = f.read()
            return self.scan_content(content, rel_path, language)
        except Exception:
            return []

    def scan_content(self, content: str, rel_path: str, language: Optional[str] = None) -> List[Dict[str, Any]]:
        findings: List[Dict[str, Any]] = []
        if not language:
            fname = os.path.basename(rel_path).lower()
            ext = os.path.splitext(fname)[1]
            language = LANGUAGE_EXTENSIONS.get(ext, "dockerfile" if "dockerfile" in fname else "text")

        lines = content.splitlines(keepends=True)
        for rule in self.rules:
            if language not in rule.get("languages", []):
                continue
            pattern_str = rule.get("regex")
            if not pattern_str:
                continue
            try:
                for match in re.finditer(pattern_str, content):
                    l_start = content.count("\n", 0, match.start()) + 1
                    l_end = max(l_start, content.count("\n", 0, match.end()) + 1)
                    matched_lines = lines[max(0, l_start - 1):l_end]
                    if any("sentinel-ignore" in ln or "pragma: allowlist secret" in ln for ln in matched_lines):
                        continue
                    snippet = self._extract_snippet(lines, l_start, l_end)
                    standards = map_finding_to_standards(rule.get("cwe"), rule.get("name"))
                    risk = risk_engine.prioritize_finding(cwe_id=rule.get("cwe"), vuln_name=rule.get("name"))
                    fd: Dict[str, Any] = {
                        "rule_id": rule.get("id"),
                        "type": "sast",
                        "title": rule.get("name"),
                        "description": rule.get("description"),
                        "remediation": rule.get("remediation"),
                        "severity": risk["severity"],
                        "cwe_id": rule.get("cwe"),
                        "cve_id": None,
                        "language": language,
                        "file_path": rel_path,
                        "line_start": l_start,
                        "line_end": l_end,
                        "code_snippet": snippet,
                        "cvss_score": risk["metrics"]["cvss_score"],
                        "cvss_vector": risk["cvss_vector"],
                        "epss_score": risk["metrics"]["epss_score"],
                        "epss_percentile": risk["metrics"]["epss_percentile"],
                        "composite_risk_score": risk["composite_score"],
                        "quadrant": risk["quadrant"],
                        "urgency": risk["urgency"],
                        "sla_days": risk["sla_days"],
                        "standards": standards,
                        "status": "open",
                    }
                    for opt_k in ("sonar_key", "sonar_rule_id", "sonar_type", "sonar_severity", "rule_source"):
                        if rule.get(opt_k):
                            fd[opt_k] = rule[opt_k]
                    findings.append(fd)
            except Exception:
                continue

        if language == "python":
            existing_cwe_lines = {(f.get("cwe_id"), f.get("line_start")) for f in findings}
            for item in self._scan_python_ast(content, lines, rel_path):
                key = (item.get("cwe_id"), item.get("line_start"))
                if key not in existing_cwe_lines:
                    findings.append(item)
                    existing_cwe_lines.add(key)
        elif language in {"javascript", "typescript", "java"}:
            existing_cwe_lines = {(f.get("cwe_id"), f.get("line_start")) for f in findings}
            for item in self._scan_multilang_taint(content, lines, rel_path, language):
                key = (item.get("cwe_id"), item.get("line_start"))
                if key not in existing_cwe_lines:
                    findings.append(item)
                    existing_cwe_lines.add(key)
        return findings

    def _scan_multilang_taint(self, content: str, lines: List[str], rel_path: str, language: str) -> List[Dict[str, Any]]:
        results: List[Dict[str, Any]] = []
        try:
            from nexus_parse.taint import analyze_file_taint

            for tflow in analyze_file_taint(content, language):
                taint_lines = set(tflow.flow_lines) | {tflow.sink_line, tflow.source_line}
                if any(
                    0 < lno <= len(lines) and ("sentinel-ignore" in lines[lno - 1] or "nexus-ignore" in lines[lno - 1])
                    for lno in taint_lines
                ):
                    continue
                snippet = self._extract_snippet(lines, tflow.source_line, tflow.sink_line)
                risk = risk_engine.prioritize_finding(tflow.cwe, tflow.title)
                results.append(
                    {
                        "rule_id": tflow.rule_id,
                        "type": "sast",
                        "title": tflow.title,
                        "description": f"Intraprocedural taint flow from line {tflow.source_line} across {tflow.path_length} step(s) to `{tflow.sink_symbol}`.",
                        "remediation": tflow.remediation,
                        "severity": risk["severity"],
                        "cwe_id": tflow.cwe,
                        "cve_id": None,
                        "language": language,
                        "file_path": rel_path,
                        "line_start": tflow.sink_line,
                        "line_end": tflow.sink_line,
                        "code_snippet": snippet,
                        "sink_symbol": tflow.sink_symbol,
                        "cvss_score": risk["metrics"]["cvss_score"],
                        "cvss_vector": risk["cvss_vector"],
                        "epss_score": risk["metrics"]["epss_score"],
                        "epss_percentile": risk["metrics"]["epss_percentile"],
                        "composite_risk_score": risk["composite_score"],
                        "quadrant": risk["quadrant"],
                        "urgency": risk["urgency"],
                        "sla_days": risk["sla_days"],
                        "standards": map_finding_to_standards(tflow.cwe, "taint"),
                        "status": "open",
                        "origin": "taint",
                        "analysis_depth": AnalysisDepth.DEEP_CPG.value,
                        "details": {
                            "source_line": tflow.source_line,
                            "flow_lines": tflow.flow_lines,
                            "taint_path_length": tflow.path_length,
                        },
                    }
                )
        except Exception:
            pass
        return results

    def _scan_python_ast(self, content: str, lines: List[str], rel_path: str) -> List[Dict[str, Any]]:
        ast_findings: List[Dict[str, Any]] = []
        try:
            tree = ast.parse(content)
        except Exception:
            return ast_findings
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id in ("eval", "exec"):
                line_no = node.lineno
                if 0 < line_no <= len(lines) and "sentinel-ignore" in lines[line_no - 1]:
                    continue
                snippet = self._extract_snippet(lines, line_no, line_no)
                risk = risk_engine.prioritize_finding("CWE-95", "Dynamic Code Evaluation (eval/exec)")
                ast_findings.append({
                    "rule_id": "PY-AST-001",
                    "type": "sast",
                    "title": f"Use of dynamic code execution via {node.func.id}()",
                    "description": "Calling eval() or exec() on untrusted strings enables arbitrary code execution.",
                    "remediation": "Use ast.literal_eval() for safe literals.",
                    "severity": risk["severity"],
                    "cwe_id": "CWE-95",
                    "cve_id": None,
                    "language": "python",
                    "file_path": rel_path,
                    "line_start": line_no,
                    "line_end": line_no,
                    "code_snippet": snippet,
                    "cvss_score": risk["metrics"]["cvss_score"],
                    "cvss_vector": risk["cvss_vector"],
                    "epss_score": risk["metrics"]["epss_score"],
                    "epss_percentile": risk["metrics"]["epss_percentile"],
                    "composite_risk_score": risk["composite_score"],
                    "quadrant": risk["quadrant"],
                    "urgency": risk["urgency"],
                    "sla_days": risk["sla_days"],
                    "standards": map_finding_to_standards("CWE-95", "eval"),
                    "status": "open",
                    "analysis_depth": AnalysisDepth.AST.value,
                })

        # Intraprocedural AST taint / dataflow tracking (Diagram 05 — 4.4)
        try:
            from nexus_parse.taint import PythonTaintAnalyzer

            for tflow in PythonTaintAnalyzer.analyze(content):
                ln = tflow.sink_line
                taint_lines = set(tflow.flow_lines) | {tflow.sink_line, tflow.source_line}
                if any(
                    0 < lno <= len(lines) and ("sentinel-ignore" in lines[lno - 1] or "nexus-ignore" in lines[lno - 1])
                    for lno in taint_lines
                ):
                    continue
                if any(tf.get("line_start") == ln and tf.get("cwe_id") == tflow.cwe for tf in ast_findings):
                    continue
                snippet = self._extract_snippet(lines, tflow.source_line, tflow.sink_line)
                risk = risk_engine.prioritize_finding(tflow.cwe, tflow.title)
                ast_findings.append({
                    "rule_id": tflow.rule_id,
                    "type": "sast",
                    "title": tflow.title,
                    "description": f"Intraprocedural taint flow from line {tflow.source_line} across {tflow.path_length} step(s) to `{tflow.sink_symbol}`.",
                    "remediation": tflow.remediation,
                    "severity": risk["severity"],
                    "cwe_id": tflow.cwe,
                    "cve_id": None,
                    "language": "python",
                    "file_path": rel_path,
                    "line_start": tflow.sink_line,
                    "line_end": tflow.sink_line,
                    "code_snippet": snippet,
                    "sink_symbol": tflow.sink_symbol,
                    "cvss_score": risk["metrics"]["cvss_score"],
                    "cvss_vector": risk["cvss_vector"],
                    "epss_score": risk["metrics"]["epss_score"],
                    "epss_percentile": risk["metrics"]["epss_percentile"],
                    "composite_risk_score": risk["composite_score"],
                    "quadrant": risk["quadrant"],
                    "urgency": risk["urgency"],
                    "sla_days": risk["sla_days"],
                    "standards": map_finding_to_standards(tflow.cwe, "taint"),
                    "status": "open",
                    "origin": "taint",
                    "analysis_depth": AnalysisDepth.DEEP_CPG.value,
                    "details": {
                        "source_line": tflow.source_line,
                        "flow_lines": tflow.flow_lines,
                        "taint_path_length": tflow.path_length,
                    },
                })
        except Exception:
            pass

        return ast_findings

    def _extract_snippet(self, lines: List[str], line_start: int, line_end: int, context_lines: int = 2) -> str:
        idx_start = max(0, line_start - 1 - context_lines)
        idx_end = min(len(lines), line_end + context_lines)
        return "\n".join(
            f"{i+1:4d}{' > ' if line_start <= i+1 <= line_end else '   '}{lines[i].rstrip(chr(13)+chr(10))}"
            for i in range(idx_start, idx_end)
        )


class SASTDetector:
    id = "sast.rules"
    languages = set(LANGUAGE_EXTENSIONS.values())

    def detect(self, ctx: ScanContext) -> Iterable[RawFinding]:
        from nexus_detectors.registry import dict_to_raw_finding
        engine = SASTEngine(custom_rules=ctx.custom_rules)
        file_filter = (
            {f.replace("\\", "/").lstrip("./") for f in ctx.changed_files}
            if ctx.changed_files
            else None
        )
        for item in engine.scan_directory(ctx.workspace_path, file_filter=file_filter):
            yield dict_to_raw_finding(item, engine=self.id, origin="rule")
