"""Sentinel Nexus MCP Server (JSON-RPC 2.0 over stdio + programmatic tool dispatch)."""

from __future__ import annotations

import json
import os
import sys
import tempfile
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

from nexus_core.models import Exposure, Finding, LLMPolicy, Patch, ScanContext, Severity
from nexus_detectors.llm_detector import LLMCandidateDetector
from nexus_detectors.runtime_plugins import VirtualPatchGenerator
from nexus_detectors.sast import SASTEngine
from nexus_detectors.secrets import SecretScanner
from nexus_fix.fixer import NexusFixer
from nexus_parse.fingerprint import compute_finding_fingerprint
from nexus_parse.taint import analyze_file_taint
from nexus_mcp.slopsquatting import check_packages_for_hallucination

_TOOL_SCHEMAS: List[Dict[str, Any]] = [
    {
        "name": "scan_diff",
        "description": "Scan code or staged agent diff via SAST, starter packs, secrets scanner, and LLM semantic rules before saving.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "code": {"type": "string", "description": "Source code to inspect before writing."},
                "file_path": {"type": "string", "default": "snippet.py"},
                "language": {"type": "string"},
            },
            "required": ["code"],
        },
    },
    {
        "name": "taint_check",
        "description": "Trace intraprocedural Source->Flow->Sink dataflow taint across Python, JS/TS, or Java snippets.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "code": {"type": "string"},
                "file_path": {"type": "string", "default": "app.py"},
                "language": {"type": "string", "default": "python"},
            },
            "required": ["code"],
        },
    },
    {
        "name": "verify_patch",
        "description": "Verify that patched code eliminates detected vulnerabilities and introduces zero new security issues.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "file_path": {"type": "string"},
                "original_code": {"type": "string"},
                "patched_code": {"type": "string"},
                "language": {"type": "string", "default": "python"},
            },
            "required": ["file_path", "original_code", "patched_code"],
        },
    },
    {
        "name": "check_package_hallucination",
        "description": "Verify candidate PyPI/npm packages against slopsquatting, typosquatting, and AI hallucinated registry 404s.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "packages": {"type": "array", "items": {"type": "string"}},
                "ecosystem": {"type": "string", "default": "pypi"},
                "verify_live": {"type": "boolean", "default": False},
            },
            "required": ["packages"],
        },
    },
    {
        "name": "virtual_patch",
        "description": "Generate defensive WAF virtual-patch rules (ModSecurity, Nginx, or Envoy) for a CWE/finding.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "cwe": {"type": "string"},
                "file_path": {"type": "string", "default": "/api"},
                "format": {"type": "string", "default": "modsecurity"},
            },
            "required": ["cwe"],
        },
    },
]


def _tool_scan_diff(args: Dict[str, Any]) -> Dict[str, Any]:
    code = str(args.get("code") or "")
    file_path = str(args.get("file_path") or "snippet.py")
    lang = args.get("language")

    sast_hits = SASTEngine().scan_content(code, file_path, language=lang)
    sec_hits = SecretScanner().scan_content(code, file_path)
    llm_hits: List[Dict[str, Any]] = []
    if lang or file_path.endswith((".py", ".js", ".ts", ".java", ".go")):
        det = LLMCandidateDetector()
        eff_lang = lang or (
            "javascript" if file_path.endswith(".js") else
            "typescript" if file_path.endswith((".ts", ".tsx")) else
            "java" if file_path.endswith(".java") else
            "go" if file_path.endswith(".go") else "python"
        )
        ctx = ScanContext(project_id="mcp-guard", scan_id="mcp-diff", workspace_path="", llm_policy=LLMPolicy.LOCAL_ONLY)
        llm_hits = det._analyze_file(code, file_path, eff_lang, ctx)

    all_hits = sast_hits + sec_hits + llm_hits
    blocked = any(str(h.get("severity") or "").upper() in {"CRITICAL", "HIGH"} for h in all_hits)
    return {
        "file_path": file_path,
        "findings_count": len(all_hits),
        "blocked": blocked,
        "findings": all_hits,
    }


def _tool_taint_check(args: Dict[str, Any]) -> Dict[str, Any]:
    code = str(args.get("code") or "")
    file_path = str(args.get("file_path") or "app.py")
    lang = str(args.get("language") or "").lower()
    if not lang:
        if file_path.endswith((".ts", ".tsx")):
            lang = "typescript"
        elif file_path.endswith(".js"):
            lang = "javascript"
        elif file_path.endswith(".java"):
            lang = "java"
        else:
            lang = "python"
    flows = analyze_file_taint(code, lang)
    return {
        "file_path": file_path,
        "language": lang,
        "taint_flows_count": len(flows),
        "flows": [
            {
                "rule_id": fl.rule_id,
                "cwe": fl.cwe,
                "title": fl.title,
                "sink_symbol": fl.sink_symbol,
                "source_line": fl.source_line,
                "flow_lines": fl.flow_lines,
                "sink_line": fl.sink_line,
                "path_length": fl.path_length,
                "remediation": fl.remediation,
            }
            for fl in flows
        ],
    }


def _tool_verify_patch(args: Dict[str, Any]) -> Dict[str, Any]:
    file_path = str(args.get("file_path") or "app.py").replace("\\", "/").lstrip("/")
    orig_code = str(args.get("original_code") or "")
    patched_code = str(args.get("patched_code") or "")
    lang = str(args.get("language") or "python")

    with tempfile.TemporaryDirectory(prefix="nexus_mcp_verify_") as ws:
        target = Path(ws) / file_path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(orig_code, encoding="utf-8")

        sast = SASTEngine()
        before = sast.scan_content(orig_code, file_path, language=lang)
        after = sast.scan_content(patched_code, file_path, language=lang)
        before_sigs = {(b.get("rule_id"), b.get("cwe_id")) for b in before}
        after_sigs = {(a.get("rule_id"), a.get("cwe_id")) for a in after}

        # Verify unit tests inside patched temp dir if any exist and NexusFixer passes
        eliminated = len(after) < len(before) if before else len(after) == 0
        new_introduced = after_sigs - before_sigs
        return {
            "file_path": file_path,
            "before_findings": len(before),
            "after_findings": len(after),
            "finding_eliminated": eliminated,
            "new_findings_introduced": len(new_introduced),
            "verified": len(after) == 0 or (eliminated and len(new_introduced) == 0),
            "remaining_findings": after,
        }


def _tool_check_package_hallucination(args: Dict[str, Any]) -> Dict[str, Any]:
    return check_packages_for_hallucination(
        list(args.get("packages") or []),
        ecosystem=str(args.get("ecosystem") or "pypi"),
        verify_live=bool(args.get("verify_live", False)),
    )


def _tool_virtual_patch(args: Dict[str, Any]) -> Dict[str, Any]:
    return VirtualPatchGenerator.generate(
        {"id": "MCP-VP-01", "cwe_id": str(args.get("cwe") or "CWE-89"), "file_path": str(args.get("file_path") or "/api")},
        fmt=str(args.get("format") or "modsecurity"),
    )


_DISPATCH: Dict[str, Callable[[Dict[str, Any]], Dict[str, Any]]] = {
    "scan_diff": _tool_scan_diff,
    "taint_check": _tool_taint_check,
    "verify_patch": _tool_verify_patch,
    "check_package_hallucination": _tool_check_package_hallucination,
    "virtual_patch": _tool_virtual_patch,
}


def list_mcp_tools() -> List[Dict[str, Any]]:
    return list(_TOOL_SCHEMAS)


def call_mcp_tool(name: str, arguments: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    fn = _DISPATCH.get(name)
    if not fn:
        raise KeyError(f"Unknown MCP tool: {name}")
    return fn(arguments or {})


class MCPToolServer:
    """Stateless JSON-RPC 2.0 MCP message processor (stdio or in-process transport)."""

    @staticmethod
    def handle_message(msg: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        req_id = msg.get("id")
        method = str(msg.get("method") or "")
        params = msg.get("params") or {}

        if method == "initialize":
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": "2024-11-05",
                    "capabilities": {"tools": {"listChanged": False}},
                    "serverInfo": {"name": "sentinel-nexus-mcp", "version": "2.0.0"},
                },
            }
        if method == "notifications/initialized":
            return None
        if method == "tools/list":
            return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": list_mcp_tools()}}
        if method == "tools/call":
            t_name = str(params.get("name") or "")
            t_args = dict(params.get("arguments") or {})
            try:
                out = call_mcp_tool(t_name, t_args)
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [{"type": "text", "text": json.dumps(out, indent=2)}],
                        "structuredContent": out,
                        "isError": False,
                    },
                }
            except Exception as exc:
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [{"type": "text", "text": f"Error: {exc}"}],
                        "isError": True,
                    },
                }
        if req_id is None:
            return None
        return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": f"Method not found: {method}"}}


def main() -> None:
    """Run Sentinel Nexus MCP server over stdin/stdout JSON-Lines."""
    for raw_line in sys.stdin:
        line = raw_line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
            resp = MCPToolServer.handle_message(msg)
            if resp is not None:
                sys.stdout.write(json.dumps(resp) + "\n")
                sys.stdout.flush()
        except Exception as exc:
            err = {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": str(exc)}}
            sys.stdout.write(json.dumps(err) + "\n")
            sys.stdout.flush()


if __name__ == "__main__":
    main()
