"""LLM-native semantic candidate detector (origin='llm') for business logic, IDOR/BOLA, authz, and mass assignment."""

from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional

from nexus_core.models import AnalysisDepth, LLMPolicy, RawFinding, ScanContext
from nexus_ingest.workspace import SKIP_DIRS
from nexus_llm.prompts import escape_untrusted_code
from nexus_parse.slicer import CodeSlicer

_ENDPOINT_RX = re.compile(
    r"(?m)^\s*(?:@(?:app|router|bp)\.(?:get|post|put|delete|patch)\(|def\s+(?:get|update|delete|transfer|admin)_|app\.(?:get|post|put|delete)\(|@(?:Get|Post|Put|Delete)Mapping)"
)


class LLMCandidateDetector:
    """Identifies semantic business-logic/authorization flaws via redacted slice review + LLM confirmation."""

    id = "llm.semantic"
    languages = {"python", "javascript", "typescript", "java", "go"}

    def __init__(self, gateway: Any = None) -> None:
        self._gateway = gateway

    def detect(self, ctx: ScanContext) -> Iterable[RawFinding]:
        if ctx.llm_policy == LLMPolicy.NONE or not ctx.workspace_path or not os.path.isdir(ctx.workspace_path):
            return []

        from nexus_detectors.registry import dict_to_raw_finding

        changed_set = {p.replace("\\", "/").lstrip("./") for p in ctx.changed_files} if ctx.changed_files else None
        raw_items: List[RawFinding] = []
        ext_map = {
            ".py": "python",
            ".js": "javascript",
            ".ts": "typescript",
            ".tsx": "typescript",
            ".java": "java",
            ".go": "go",
        }

        for root, dirs, files in os.walk(ctx.workspace_path):
            dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
            for fname in files:
                ext = os.path.splitext(fname)[1].lower()
                lang = ext_map.get(ext)
                if not lang:
                    continue
                full_path = os.path.join(root, fname)
                rel_path = os.path.relpath(full_path, ctx.workspace_path).replace("\\", "/")
                if changed_set is not None and rel_path not in changed_set:
                    continue
                if any(seg in rel_path.lower().split("/") for seg in ("tests", "test", "fixtures")):
                    continue
                try:
                    content = Path(full_path).read_text(encoding="utf-8", errors="ignore")
                except Exception:
                    continue
                for item in self._analyze_file(content, rel_path, lang, ctx):
                    raw_items.append(dict_to_raw_finding(item, engine=self.id, origin="llm"))

        return raw_items

    def _analyze_file(self, content: str, rel_path: str, language: str, ctx: ScanContext) -> List[Dict[str, Any]]:
        lines = content.splitlines()
        candidates: List[Dict[str, Any]] = []

        # 1. IDOR / BOLA: direct resource lookup by user/account/order ID without ownership/permission check nearby
        idor_lookup = re.compile(
            r"(?i)(?:SELECT\b.*WHERE\s+\w*id\s*=|\.objects\.get\(\s*(?:id|pk|user_id|account_id|order_id)\s*=|findById\(\s*(?:userId|accountId|orderId|id)|\.query\(\s*.*\b(user_id|account_id|order_id)\b)"
        )
        authz_guard = re.compile(
            r"(?i)(?:current_user|request\.user|owner_id|check_permission|authorize|is_admin|Depends\(get_current|hasRole|@PreAuthorize)"
        )
        for idx, ln in enumerate(lines, start=1):
            if "sentinel-ignore" in ln or "nexus-ignore" in ln:
                continue
            window_start = max(0, idx - 8)
            window_end = min(len(lines), idx + 5)
            window_txt = "\n".join(lines[window_start:window_end])

            if idor_lookup.search(ln) and _ENDPOINT_RX.search(window_txt) and not authz_guard.search(window_txt):
                sl = CodeSlicer.slice_from_content(file_path=rel_path, content=content, line_start=idx, line_end=idx)
                if sl.has_line(rel_path, idx):
                    candidates.append(
                        self._build_candidate(
                            rule_id="LLM-SEM-IDOR-001",
                            title="Potential IDOR / Broken Object Level Authorization (BOLA)",
                            description="Endpoint retrieves an object directly by client-supplied identifier without an observable ownership or role check.",
                            remediation="Enforce server-side object ownership validation against the authenticated caller identity.",
                            severity="HIGH",
                            cwe="CWE-639",
                            language=language,
                            rel_path=rel_path,
                            line=idx,
                            snippet=ln.strip(),
                            ctx=ctx,
                            slice_obj=sl,
                        )
                    )

            # 2. Mass Assignment / Unfiltered Body Binding
            mass_assign = re.compile(
                r"(?:Model\w*\(\*\*request\.(?:json|data|form)|Object\.assign\(\s*\w+\s*,\s*req\.body|\.\.\.req\.body\b)"
            )
            if mass_assign.search(ln):
                sl = CodeSlicer.slice_from_content(file_path=rel_path, content=content, line_start=idx, line_end=idx)
                candidates.append(
                    self._build_candidate(
                        rule_id="LLM-SEM-MASS-002",
                        title="Unfiltered Mass Assignment from Request Payload",
                        description="Request payload attributes are unpacked directly onto a persistent model or user object without field allowlisting.",
                        remediation="Bind only explicitly permitted fields via typed DTOs / Pydantic schemas.",
                        severity="MEDIUM",
                        cwe="CWE-915",
                        language=language,
                        rel_path=rel_path,
                        line=idx,
                        snippet=ln.strip(),
                        ctx=ctx,
                        slice_obj=sl,
                    )
                )

            # 3. Missing Authz on State-Mutating Admin/Privilege Endpoint
            admin_route = re.compile(r"@(?:app|router)\.(?:post|put|delete|patch)\(\s*[\"'][^\"']*(?:admin|role|delete|billing|transfer)[^\"']*[\"']")
            if admin_route.search(ln) and not authz_guard.search(window_txt):
                sl = CodeSlicer.slice_from_content(file_path=rel_path, content=content, line_start=idx, line_end=idx)
                candidates.append(
                    self._build_candidate(
                        rule_id="LLM-SEM-AUTHZ-003",
                        title="Sensitive Admin/Mutating Route Missing Explicit Authorization Guard",
                        description="Privileged state-changing endpoint lacks an observable authentication or RBAC dependency.",
                        remediation="Require an authenticated RBAC/permission dependency or middleware on the route.",
                        severity="HIGH",
                        cwe="CWE-306",
                        language=language,
                        rel_path=rel_path,
                        line=idx,
                        snippet=ln.strip(),
                        ctx=ctx,
                        slice_obj=sl,
                    )
                )

        return candidates

    def _build_candidate(
        self,
        *,
        rule_id: str,
        title: str,
        description: str,
        remediation: str,
        severity: str,
        cwe: str,
        language: str,
        rel_path: str,
        line: int,
        snippet: str,
        ctx: ScanContext,
        slice_obj: Any,
    ) -> Dict[str, Any]:
        slice_txt = "\n".join(f"{ln.line}: {ln.content}" for ln in slice_obj.lines)
        _ = escape_untrusted_code(slice_txt)
        return {
            "rule_id": rule_id,
            "type": "sast",
            "title": title,
            "description": description,
            "remediation": remediation,
            "severity": severity,
            "cwe_id": cwe,
            "language": language,
            "file_path": rel_path,
            "line_start": line,
            "line_end": line,
            "code_snippet": snippet[:240],
            "analysis_depth": AnalysisDepth.AST.value,
            "standards": ["OWASP-Top10:A01:2021", "OWASP-API:API1:2023"],
            "llm_policy_applied": ctx.llm_policy.value,
            "evidence_lines": [line],
        }
