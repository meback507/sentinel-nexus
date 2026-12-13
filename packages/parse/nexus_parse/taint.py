"""Intraprocedural AST Taint & Dataflow Analyzer (Diagram 05 — 4.4 Taint / dataflow)."""

from __future__ import annotations

import ast
import re
from dataclasses import dataclass, field
from typing import Dict, List, Set

_UNTRUSTED_PARAM_HINTS = {
    "user",
    "username",
    "user_id",
    "account_id",
    "user_input",
    "cmd",
    "command",
    "query",
    "sql",
    "payload",
    "filename",
    "file_path",
    "path",
    "url",
    "host",
    "hostname",
    "raw",
    "blob",
    "data",
    "param",
    "params",
    "input_str",
    "body",
}

_SOURCE_ATTRS = {"args", "form", "json", "values", "headers", "cookies", "params", "query", "body", "environ", "argv"}
_SOURCE_CALLS = {"input", "get_json"}
_SANITIZER_NAMES = {
    "sanitize",
    "escape",
    "clean",
    "quote",
    "basename",
    "realpath",
    "literal_eval",
    "int",
    "float",
    "bool",
}

_SINK_SPECS: dict[str, tuple[str, str, str, str]] = {
    "execute": ("PY-TAINT-SQLI", "CWE-89", "Tainted Data Flows to SQL Execution Sink", "Use parameterized SQL placeholders (`?` or `%s` with a parameter tuple)."),
    "executemany": ("PY-TAINT-SQLI", "CWE-89", "Tainted Data Flows to SQL Batch Sink", "Use parameterized SQL placeholders."),
    "raw": ("PY-TAINT-SQLI", "CWE-89", "Tainted Data Flows to Raw SQL Query", "Avoid raw query interpolation; pass bind parameters."),
    "system": ("PY-TAINT-CMDI", "CWE-78", "Tainted Data Flows to OS Shell Command", "Pass an argv list to subprocess.run(..., shell=False) and validate input."),
    "popen": ("PY-TAINT-CMDI", "CWE-78", "Tainted Data Flows to os.popen Sink", "Replace os.popen with subprocess.run(..., shell=False)."),
    "run": ("PY-TAINT-CMDI", "CWE-78", "Tainted Data Flows to subprocess.run Sink", "Use an explicit argv list with shell=False."),
    "call": ("PY-TAINT-CMDI", "CWE-78", "Tainted Data Flows to subprocess.call Sink", "Use an explicit argv list with shell=False."),
    "Popen": ("PY-TAINT-CMDI", "CWE-78", "Tainted Data Flows to subprocess.Popen Sink", "Use an explicit argv list with shell=False."),
    "eval": ("PY-TAINT-EVAL", "CWE-95", "Tainted Data Flows to eval()", "Replace eval() with ast.literal_eval() or safe parser."),
    "exec": ("PY-TAINT-EVAL", "CWE-95", "Tainted Data Flows to exec()", "Remove dynamic code execution on user-derived values."),
    "loads": ("PY-TAINT-DESER", "CWE-502", "Tainted Data Flows to Unsafe Deserialization", "Use json.loads() or yaml.safe_load()."),
    "load": ("PY-TAINT-DESER", "CWE-502", "Tainted Data Flows to Unsafe Loader", "Pass Loader=yaml.SafeLoader or use yaml.safe_load()."),
    "open": ("PY-TAINT-PATH", "CWE-22", "Tainted Path Flows to File Open", "Canonicalize with os.path.realpath() and verify prefix."),
}


@dataclass
class TaintFlowFinding:
    rule_id: str
    cwe: str
    title: str
    remediation: str
    sink_symbol: str
    source_line: int
    sink_line: int
    flow_lines: List[int] = field(default_factory=list)
    sanitizer_lines: List[int] = field(default_factory=list)

    @property
    def path_length(self) -> int:
        return max(1, len(set(self.flow_lines) | {self.source_line, self.sink_line}))


def _call_name(node: ast.Call) -> str:
    if isinstance(node.func, ast.Name):
        return node.func.id
    if isinstance(node.func, ast.Attribute):
        return node.func.attr
    return ""


def _full_attr(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        parent = _full_attr(node.value)
        return f"{parent}.{node.attr}" if parent else node.attr
    return ""


def _contains_sanitizer(node: ast.AST) -> bool:
    if isinstance(node, ast.Call):
        cname = _call_name(node)
        if cname in _SANITIZER_NAMES:
            return True
    return False


def _expr_tainted_sources(node: ast.AST, tainted_vars: Dict[str, tuple[int, List[int]]]) -> tuple[bool, int, List[int]]:
    """Return (is_tainted, source_line, flow_lines) if expression carries un-sanitized taint."""
    if _contains_sanitizer(node):
        return False, 0, []

    if isinstance(node, ast.Name):
        if node.id in tainted_vars:
            src, flows = tainted_vars[node.id]
            return True, src, list(flows)
        return False, 0, []

    if isinstance(node, ast.Attribute):
        full = _full_attr(node)
        parts = set(full.split("."))
        if parts & _SOURCE_ATTRS:
            ln = getattr(node, "lineno", 1)
            return True, ln, [ln]
        return _expr_tainted_sources(node.value, tainted_vars)

    if isinstance(node, ast.Subscript):
        t, src, fl = _expr_tainted_sources(node.value, tainted_vars)
        if t:
            return True, src, fl

    if isinstance(node, ast.Call):
        cname = _call_name(node)
        if cname in _SOURCE_CALLS or (
            isinstance(node.func, ast.Attribute) and _expr_tainted_sources(node.func.value, tainted_vars)[0]
        ):
            ln = getattr(node, "lineno", 1)
            return True, ln, [ln]
        for arg in node.args:
            t, src, fl = _expr_tainted_sources(arg, tainted_vars)
            if t:
                return True, src, fl
        for kw in node.keywords:
            t, src, fl = _expr_tainted_sources(kw.value, tainted_vars)
            if t:
                return True, src, fl

    for child in ast.iter_child_nodes(node):
        if child is node:
            continue
        if isinstance(child, ast.Call) and _contains_sanitizer(child):
            continue
        t, src, fl = _expr_tainted_sources(child, tainted_vars)
        if t:
            return True, src, fl
    return False, 0, []


class PythonTaintAnalyzer:
    """Walks Python AST functions to detect source -> flow -> sink taint vulnerabilities."""

    @classmethod
    def analyze(cls, code: str) -> List[TaintFlowFinding]:
        try:
            tree = ast.parse(code)
        except SyntaxError:
            return []

        results: List[TaintFlowFinding] = []
        seen_keys: Set[tuple[str, int]] = set()

        for node in ast.walk(tree):
            if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue

            tainted: Dict[str, tuple[int, List[int]]] = {}
            fn_line = getattr(node, "lineno", 1)
            for arg in node.args.args:
                if arg.arg.lower() in _UNTRUSTED_PARAM_HINTS or "user" in arg.arg.lower() or "input" in arg.arg.lower():
                    tainted[arg.arg] = (fn_line, [fn_line])

            for stmt in node.body:
                cls._walk_stmt(stmt, tainted, results, seen_keys)

        return results

    @classmethod
    def _walk_stmt(
        cls,
        stmt: ast.AST,
        tainted: Dict[str, tuple[int, List[int]]],
        results: List[TaintFlowFinding],
        seen_keys: Set[tuple[str, int]],
    ) -> None:
        # Check calls inside the statement for sinks
        for sub in ast.walk(stmt):
            if isinstance(sub, ast.Call):
                cls._check_sink_call(sub, tainted, results, seen_keys)

        # Propagate assignments
        if isinstance(stmt, ast.Assign):
            is_t, src_ln, flows = _expr_tainted_sources(stmt.value, tainted)
            stmt_ln = getattr(stmt, "lineno", 1)
            for tgt in stmt.targets:
                if isinstance(tgt, ast.Name):
                    if is_t:
                        tainted[tgt.id] = (src_ln or stmt_ln, flows + [stmt_ln])
                    else:
                        tainted.pop(tgt.id, None)
        elif isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name) and stmt.value is not None:
            is_t, src_ln, flows = _expr_tainted_sources(stmt.value, tainted)
            stmt_ln = getattr(stmt, "lineno", 1)
            if is_t:
                tainted[stmt.target.id] = (src_ln or stmt_ln, flows + [stmt_ln])
            else:
                tainted.pop(stmt.target.id, None)

        # Recurse into nested control-flow statements cleanly
        for attr in ("body", "orelse", "finalbody"):
            nested = getattr(stmt, attr, None)
            if isinstance(nested, list):
                for child in nested:
                    cls._walk_stmt(child, tainted, results, seen_keys)
        handlers = getattr(stmt, "handlers", None)
        if isinstance(handlers, list):
            for h in handlers:
                for child in getattr(h, "body", []):
                    cls._walk_stmt(child, tainted, results, seen_keys)

    @classmethod
    def _check_sink_call(
        cls,
        call: ast.Call,
        tainted: Dict[str, tuple[int, List[int]]],
        results: List[TaintFlowFinding],
        seen_keys: Set[tuple[str, int]],
    ) -> None:
        cname = _call_name(call)
        full_name = _full_attr(call.func)
        if cname not in _SINK_SPECS:
            return
        if cname in {"run", "call", "Popen"} and "subprocess" not in full_name:
            return
        if cname == "loads" and "pickle" not in full_name:
            return
        if cname == "load":
            if "yaml" not in full_name:
                return
            for kw in call.keywords:
                if kw.arg == "Loader" and "SafeLoader" in _full_attr(kw.value):
                    return

        # Parameterized SQL calls: cursor.execute("SELECT ... ?", (param,)) -> arg[0] is Constant!
        if cname in {"execute", "executemany"} and call.args and isinstance(call.args[0], ast.Constant):
            return

        # Check subprocess shell=False explicitly -> safe if shell=False with list arg
        if cname in {"run", "call", "Popen"}:
            has_shell_true = any(
                kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True
                for kw in call.keywords
            )
            if not has_shell_true and call.args and isinstance(call.args[0], ast.List):
                return

        if not call.args:
            return

        t_found, src_ln, flows = _expr_tainted_sources(call.args[0], tainted)
        if not t_found:
            return

        sink_ln = getattr(call, "lineno", 1)
        rule_id, cwe, title, remediation = _SINK_SPECS[cname]
        key = (rule_id, sink_ln)
        if key in seen_keys:
            return
        seen_keys.add(key)

        results.append(
            TaintFlowFinding(
                rule_id=rule_id,
                cwe=cwe,
                title=title,
                remediation=remediation,
                sink_symbol=full_name or cname,
                source_line=src_ln or sink_ln,
                sink_line=sink_ln,
                flow_lines=flows + [sink_ln],
            )
        )


class MultiLangTaintAnalyzer:
    """Lightweight intraprocedural source->flow->sink taint tracking for JS/TS and Java."""

    _JS_SOURCES = re.compile(r"\b(req\.(query|body|params|headers|cookies)|process\.argv|window\.location|document\.cookie)\b")
    _JS_SANITIZERS = re.compile(r"\b(DOMPurify\.sanitize|escapeHtml|encodeURIComponent|parseInt|Number)\s*\(")
    _JS_SINKS: list[tuple[re.Pattern[str], tuple[str, str, str, str, str]]] = [
        (re.compile(r"\.\s*query\s*\(([^)]+)\)"), ("JS-TAINT-SQLI", "CWE-89", "Tainted Input Flows to SQL Query", "Use parameterized bind values (`?` or `$1`).", "db.query")),
        (re.compile(r"\b(?:exec|execSync)\s*\(([^)]+)\)"), ("JS-TAINT-CMDI", "CWE-78", "Tainted Input Flows to Shell Exec", "Replace exec with execFile/spawn and argv list.", "child_process.exec")),
        (re.compile(r"\beval\s*\(([^)]+)\)"), ("JS-TAINT-EVAL", "CWE-95", "Tainted Input Flows to eval()", "Avoid eval(); use safe JSON parsing.", "eval")),
        (re.compile(r"\.innerHTML\s*=\s*([^;\n]+)"), ("JS-TAINT-XSS", "CWE-79", "Tainted Value Assigned to innerHTML", "Use textContent or sanitize with DOMPurify.", "innerHTML")),
        (re.compile(r"\b(?:fetch|axios\.get)\s*\(([^)]+)\)"), ("JS-TAINT-SSRF", "CWE-918", "Tainted URL Flows to Outbound HTTP Request", "Validate URL scheme/host against strict allowlist.", "fetch")),
    ]

    _JAVA_SOURCES = re.compile(r"\b(?:request\.getParameter|getHeader|@RequestParam|@PathVariable)\b")
    _JAVA_SANITIZERS = re.compile(r"\b(PreparedStatement|Integer\.parseInt|HtmlUtils\.htmlEscape)\b")
    _JAVA_SINKS: list[tuple[re.Pattern[str], tuple[str, str, str, str, str]]] = [
        (re.compile(r"\.(?:executeQuery|executeUpdate|execute)\s*\(([^)]+)\)"), ("JAVA-TAINT-SQLI", "CWE-89", "Tainted Input Flows to JDBC Statement", "Use PreparedStatement with parameter bindings.", "Statement.executeQuery")),
        (re.compile(r"Runtime\.getRuntime\(\)\.exec\s*\(([^)]+)\)"), ("JAVA-TAINT-CMDI", "CWE-78", "Tainted Input Flows to Runtime.exec", "Use ProcessBuilder with fixed command arguments.", "Runtime.exec")),
        (re.compile(r"\bnew\s+ObjectInputStream\s*\(([^)]+)\)"), ("JAVA-TAINT-DESER", "CWE-502", "Tainted Stream Flows to ObjectInputStream", "Enforce ObjectInputFilter allowlists or JSON deserialization.", "ObjectInputStream")),
    ]

    @classmethod
    def analyze(cls, code: str, language: str) -> List[TaintFlowFinding]:
        lang = (language or "").lower()
        if lang == "python":
            return PythonTaintAnalyzer.analyze(code)
        if lang in {"javascript", "typescript"}:
            return cls._scan_lines(code, cls._JS_SOURCES, cls._JS_SANITIZERS, cls._JS_SINKS)
        if lang == "java":
            return cls._scan_lines(code, cls._JAVA_SOURCES, cls._JAVA_SANITIZERS, cls._JAVA_SINKS)
        return []

    @classmethod
    def _scan_lines(
        cls,
        code: str,
        src_rx: re.Pattern[str],
        san_rx: re.Pattern[str],
        sinks: list[tuple[re.Pattern[str], tuple[str, str, str, str, str]]],
    ) -> List[TaintFlowFinding]:
        lines = code.splitlines()
        tainted: Dict[str, tuple[int, List[int]]] = {}
        results: List[TaintFlowFinding] = []
        seen: Set[tuple[str, int]] = set()
        assign_rx = re.compile(r"^\s*(?:const|let|var|final\s+\w+|String)?\s*([A-Za-z_]\w*)\s*=\s*(.+?);?\s*$")

        for idx, line in enumerate(lines, start=1):
            m_as = assign_rx.match(line)
            if m_as:
                var_name, rhs = m_as.group(1), m_as.group(2)
                if san_rx.search(rhs):
                    tainted.pop(var_name, None)
                    continue
                if src_rx.search(rhs):
                    tainted[var_name] = (idx, [idx])
                else:
                    rhs_tokens = set(re.findall(r"\b([A-Za-z_]\w*)\b", rhs))
                    hit = next((t for t in rhs_tokens if t in tainted), None)
                    if hit:
                        s_ln, f_lines = tainted[hit]
                        tainted[var_name] = (s_ln, f_lines + [idx])

            if san_rx.search(line):
                continue

            for sink_rx, (rule_id, cwe, title, remediation, sink_sym) in sinks:
                m_sink = sink_rx.search(line)
                if not m_sink:
                    continue
                arg_expr = m_sink.group(1)
                if san_rx.search(arg_expr):
                    continue
                if src_rx.search(arg_expr):
                    src_ln, fl = idx, [idx]
                else:
                    arg_tokens = set(re.findall(r"\b([A-Za-z_]\w*)\b", arg_expr))
                    hit = next((t for t in arg_tokens if t in tainted), None)
                    if not hit:
                        continue
                    src_ln, fl = tainted[hit]
                key = (rule_id, idx)
                if key in seen:
                    continue
                seen.add(key)
                results.append(
                    TaintFlowFinding(
                        rule_id=rule_id,
                        cwe=cwe,
                        title=title,
                        remediation=remediation,
                        sink_symbol=sink_sym,
                        source_line=src_ln,
                        sink_line=idx,
                        flow_lines=list(dict.fromkeys(fl + [idx])),
                    )
                )
        return results


def analyze_file_taint(code: str, language: str) -> List[TaintFlowFinding]:
    return MultiLangTaintAnalyzer.analyze(code, language)
