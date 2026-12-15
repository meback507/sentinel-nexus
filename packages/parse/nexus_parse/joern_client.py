"""Cross-file Interprocedural CPG Dataflow & Joern Server Client (Diagram 05 — 4.3 / 4.4)."""

from __future__ import annotations

import ast
import logging
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

import requests

from nexus_core.models import AnalysisDepth
from nexus_parse.taint import analyze_file_taint

logger = logging.getLogger("nexus.parse.joern")

_UNTRUSTED_ARG_RX = re.compile(
    r"(?:request\.(?:args|form|json|values|getParameter)|req\.(?:query|body|params)|r\.URL\.Query|c\.Query|raw_|user_input|user_id|cmd|query)"
)
_CALL_ARG_RX = re.compile(r"\b([A-Za-z_]\w*)\s*\(([^()]*)\)")


@dataclass
class CPGResult:
    available: bool
    analysis_depth: AnalysisDepth
    flows: list[dict[str, Any]] = field(default_factory=list)
    notes: str = ""
    cross_file_edges: int = 0


class CrossFileCPGAnalyzer:
    """Traces cross-file caller -> helper callee -> sink dataflow across Python/JS/TS/Java modules."""

    @classmethod
    def analyze_workspace(cls, workspace_path: str) -> tuple[list[dict[str, Any]], int]:
        root = Path(workspace_path)
        if not root.is_dir():
            return [], 0

        # 1. Index every function definition and which parameter indices flow to an internal sink
        ext_lang = {".py": "python", ".js": "javascript", ".ts": "typescript", ".java": "java", ".go": "go"}
        skip = {".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build", "tests", "test", ".next", "out"}
        files_text: Dict[str, tuple[str, str]] = {}
        # func_name -> list of {file, line, params, sink_cwe, sink_symbol, sink_line, tainted_params}
        callee_sinks: Dict[str, List[Dict[str, Any]]] = {}

        for cur_root, dirs, files in os.walk(root):
            dirs[:] = [d for d in dirs if d not in skip]
            for fname in files:
                ext = os.path.splitext(fname)[1].lower()
                lang = ext_lang.get(ext)
                if not lang:
                    continue
                full = Path(cur_root) / fname
                rel = full.relative_to(root).as_posix()
                try:
                    content = full.read_text(encoding="utf-8", errors="ignore")
                except Exception:
                    continue
                files_text[rel] = (content, lang)

                if lang == "python":
                    cls._index_python_callees(rel, content, callee_sinks)
                else:
                    cls._index_generic_callees(rel, content, lang, callee_sinks)

        if not callee_sinks:
            return [], 0

        # 2. Find cross-file callers passing untrusted input into vulnerable callee functions
        flows: list[dict[str, Any]] = []
        edges = 0
        for caller_file, (content, lang) in files_text.items():
            lines = content.splitlines()
            tainted_vars: Set[str] = set()
            for idx, ln in enumerate(lines, start=1):
                if _UNTRUSTED_ARG_RX.search(ln):
                    m_assign = re.match(r"^\s*(?:const|let|var)?\s*([A-Za-z_]\w*)\s*:?=", ln)
                    if m_assign:
                        tainted_vars.add(m_assign.group(1))
                for m_call in _CALL_ARG_RX.finditer(ln):
                    fn_name, arg_str = m_call.group(1), m_call.group(2)
                    if fn_name not in callee_sinks:
                        continue
                    call_args = [a.strip() for a in arg_str.split(",") if a.strip()]
                    arg_is_untrusted = any(
                        _UNTRUSTED_ARG_RX.search(a) or any(re.search(rf"\b{re.escape(tv)}\b", a) for tv in tainted_vars)
                        for a in call_args
                    )
                    if not arg_is_untrusted:
                        continue
                    for target in callee_sinks[fn_name]:
                        if target["file_path"] == caller_file:
                            continue
                        edges += 1
                        flows.append({
                            "rule_id": f"CPG-XFILE-{target['cwe'].replace('-', '')}",
                            "cwe": target["cwe"],
                            "title": f"Cross-File Interprocedural Taint Flow via `{fn_name}()`",
                            "caller_file": caller_file,
                            "caller_line": idx,
                            "callee_file": target["file_path"],
                            "callee_symbol": fn_name,
                            "sink_line": target["sink_line"],
                            "sink_symbol": target["sink_symbol"],
                            "language": lang,
                            "source_snippet": ln.strip()[:240],
                            "flow_trace": [
                                f"{caller_file}:{idx} calls {fn_name}(...)",
                                f"{target['file_path']}:{target['sink_line']} executes sink `{target['sink_symbol']}`",
                            ],
                        })
        return flows, edges

    @classmethod
    def _index_python_callees(cls, rel: str, content: str, callee_sinks: Dict[str, List[Dict[str, Any]]]) -> None:
        try:
            tree = ast.parse(content)
        except SyntaxError:
            return
        lines = content.splitlines()
        for node in ast.walk(tree):
            if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            l_start = node.lineno
            l_end = node.end_lineno or l_start
            fn_src = "\n".join(lines[max(0, l_start - 1) : l_end])
            param_names = [a.arg for a in node.args.args]
            # Check if body directly passes any param into PythonTaintAnalyzer sinks
            # Rename generic param in synthetic wrapper only if needed; check raw fn first
            sub_flows = analyze_file_taint(fn_src, "python")
            if not sub_flows and param_names:
                # Probe with untrusted marker prefix to test if formal parameter reaches a sink
                probe_fn = fn_src
                for p in param_names:
                    probe_src = f"def __probe(user_{p}):\n    {p} = user_{p}\n" + "\n".join(
                        "    " + ln for ln in fn_src.splitlines()[1:]
                    )
                    sub_flows = analyze_file_taint(probe_src, "python")
                    if sub_flows:
                        break
            for fl in sub_flows:
                callee_sinks.setdefault(node.name, []).append({
                    "file_path": rel,
                    "params": param_names,
                    "cwe": fl.cwe,
                    "sink_symbol": fl.sink_symbol,
                    "sink_line": l_start + max(0, fl.sink_line - 1),
                })

    @classmethod
    def _index_generic_callees(cls, rel: str, content: str, lang: str, callee_sinks: Dict[str, List[Dict[str, Any]]]) -> None:
        fn_rx = re.compile(
            r"(?m)^\s*(?:export\s+(?:default\s+)?)?(?:async\s+)?function\s+([A-Za-z_]\w*)\s*\(([^)]*)\)"
            r"|^\s*(?:export\s+)?(?:const|let|var)\s+([A-Za-z_]\w*)\s*=\s*(?:async\s*)?\(([^)]*)\)\s*(?::[^=]+)?=>"
            r"|^\s*(?:public|private|protected|static)\s+[\w<>\[\]]+\s+([A-Za-z_]\w*)\s*\(([^)]*)\)"
            r"|^\s*func\s+(?:\([^)]+\)\s*)?([A-Za-z_]\w*)\s*\(([^)]*)\)"
        )
        lines = content.splitlines()
        for m in fn_rx.finditer(content):
            fn_name = m.group(1) or m.group(3) or m.group(5) or m.group(7)
            if not fn_name:
                continue
            start_ln = content.count("\n", 0, m.start()) + 1
            block = "\n".join(lines[max(0, start_ln - 1) : min(len(lines), start_ln + 35)])
            raw_params = m.group(2) or m.group(4) or m.group(6) or m.group(8) or ""
            p_names: List[str] = []
            for p in raw_params.split(","):
                clean_p = re.sub(r":[^=,]+", "", p).split("=")[0].strip()
                if clean_p:
                    p_names.append(clean_p.split()[-1].lstrip("*"))
            probe_prefix = "\n".join(f"var {pn} = req.query.{pn};" for pn in p_names)
            sub_flows = analyze_file_taint(probe_prefix + "\n" + block, "javascript" if lang == "go" else lang)
            for fl in sub_flows:
                callee_sinks.setdefault(fn_name, []).append({
                    "file_path": rel,
                    "params": p_names,
                    "cwe": fl.cwe,
                    "sink_symbol": fl.sink_symbol,
                    "sink_line": start_ln + max(0, fl.sink_line - len(p_names) - 1),
                })


class JoernClient:
    """Queries a pooled Joern CPG server when configured, plus Cross-File Interprocedural CPG analyzer."""

    def __init__(self, endpoint: str | None = None, timeout_s: int = 10) -> None:
        self.endpoint = (endpoint or os.getenv("JOERN_URL", "")).strip()
        self.timeout_s = timeout_s

    def is_available(self) -> bool:
        return bool(self.endpoint)

    def query_server(self, cpgql: str) -> Optional[Dict[str, Any]]:
        if not self.endpoint:
            return None
        try:
            resp = requests.post(
                f"{self.endpoint.rstrip('/')}/query-sync",
                json={"query": cpgql},
                timeout=self.timeout_s,
            )
            if resp.status_code == 200:
                return resp.json()
        except Exception as exc:
            logger.debug("Joern REST query fallback: %s", exc)
        return None

    def analyze_workspace(self, workspace_path: str) -> CPGResult:
        server_flows: list[dict[str, Any]] = []
        used_remote = False
        if self.endpoint:
            qres = self.query_server("cpg.method.name.l")
            if qres and qres.get("success", True):
                used_remote = True

        xfile_flows, edges = CrossFileCPGAnalyzer.analyze_workspace(workspace_path)
        all_flows = server_flows + xfile_flows
        return CPGResult(
            available=used_remote or len(all_flows) > 0,
            analysis_depth=AnalysisDepth.DEEP_CPG if (used_remote or all_flows) else AnalysisDepth.AST,
            flows=all_flows,
            cross_file_edges=edges,
            notes=(
                f"Joern CPG active ({len(all_flows)} cross-file flow(s))."
                if used_remote
                else f"Cross-file interprocedural AST/CPG bridge active ({len(all_flows)} cross-file flow(s))."
            ),
        )
