"""OpenAPI / Swagger Static Security Auditor implementing Detector Protocol + isolated API Fuzzer plugin."""

from __future__ import annotations

import json
import os
from typing import Any, Dict, Iterable, List, Optional

import yaml

from nexus_core.models import RawFinding, ScanContext
from nexus_risk.scorer import risk_engine


class APISecEngine:
    def scan_directory(self, target_dir: str) -> List[Dict[str, Any]]:
        findings: List[Dict[str, Any]] = []
        if not os.path.exists(target_dir):
            return findings
        for root, dirs, files in os.walk(target_dir):
            dirs[:] = [d for d in dirs if d not in {".git", "node_modules", "vendor", ".venv", "__pycache__", "tests", "test", "__tests__", "testing", "fixtures"}]
            for fname in files:
                low = fname.lower()
                if not any(k in low for k in ("openapi", "swagger")) or not low.endswith((".json", ".yaml", ".yml")):
                    continue
                fpath = os.path.join(root, fname)
                rel_path = os.path.relpath(fpath, target_dir)
                spec = self._load_spec(fpath)
                if spec and isinstance(spec, dict) and ("openapi" in spec or "swagger" in spec):
                    findings.extend(self._audit_spec(spec, rel_path))
        return findings

    def _load_spec(self, fpath: str) -> Optional[Dict[str, Any]]:
        try:
            with open(fpath, "r", encoding="utf-8", errors="ignore") as f:
                content = f.read()
            return json.loads(content) if fpath.endswith(".json") else yaml.safe_load(content)
        except Exception:
            return None

    def _audit_spec(self, spec: Dict[str, Any], rel_path: str) -> List[Dict[str, Any]]:
        findings: List[Dict[str, Any]] = []
        paths = spec.get("paths", {})
        global_sec = spec.get("security", [])
        servers = spec.get("servers", [])
        schemes = spec.get("schemes", [])
        insecure_urls = [s.get("url", "") for s in servers if str(s.get("url", "")).startswith("http://")]
        if ("http" in schemes and "https" not in schemes) or (insecure_urls and not any(str(s.get("url", "")).startswith("https://") for s in servers)):
            findings.append(self._build_finding(
                "API-TRANS-001", "Insecure Cleartext Transport Scheme (HTTP) in API Specification",
                "API declares unencrypted HTTP server endpoints.", "Enforce HTTPS across all servers.",
                "HIGH", "CWE-319", rel_path, 1, str(insecure_urls or schemes),
                ["OWASP-API:API2:2023", "ISO-27001:A.8.24", "PCI-DSS:Req-4.1"], 7.5, 0.08,
            ))

        for path_url, path_item in paths.items():
            if not isinstance(path_item, dict):
                continue
            has_path_id = "{" in path_url and "}" in path_url
            for method in ["get", "post", "put", "patch", "delete"]:
                op = path_item.get(method)
                if not op or not isinstance(op, dict):
                    continue
                op_sec = op.get("security")
                effective_sec = op_sec if op_sec is not None else global_sec
                if has_path_id and (effective_sec == [] or effective_sec is None):
                    findings.append(self._build_finding(
                        "API-BOLA-001", f"OWASP API1:2023 BOLA - Unauthenticated ID Endpoint ({method.upper()} {path_url})",
                        "Endpoint accesses object IDs without declared security.", "Enforce authentication and caller ownership checks.",
                        "CRITICAL", "CWE-284", rel_path, 1, f"{method.upper()} {path_url}",
                        ["OWASP-API:API1:2023", "OWASP:A01:2021", "ISO-27001:A.8.25"], 9.3, 0.58,
                    ))
                if any(w in path_url.lower() for w in ("admin", "payment", "payout", "privilege", "internal")) and (effective_sec == [] or effective_sec is None):
                    findings.append(self._build_finding(
                        "API-AUTH-001", f"OWASP API2:2023 Broken Authentication - Sensitive Endpoint ({method.upper()} {path_url})",
                        "Privileged route lacks mandatory authentication.", "Bind route to bearer/OAuth2 security scheme.",
                        "CRITICAL", "CWE-306", rel_path, 1, f"{method.upper()} {path_url}",
                        ["OWASP-API:API2:2023", "NIST-800-53:IA-2", "ISO-27001:A.8.28"], 9.8, 0.72,
                    ))
                if method in ("post", "put", "patch"):
                    schema = self._extract_request_body_schema(op, spec)
                    props = schema.get("properties", {}) if isinstance(schema, dict) else {}
                    dangerous = [p for p in props if p.lower() in {"role", "is_admin", "admin", "permissions", "verified", "balance"}]
                    if dangerous:
                        findings.append(self._build_finding(
                            "API-MASS-001", f"OWASP API3:2023 Mass Assignment ({', '.join(dangerous)})",
                            f"Body schema exposes privileged attributes {dangerous}.", "Use strict allowlisted DTO schemas.",
                            "HIGH", "CWE-915", rel_path, 1, f"{method.upper()} {path_url} -> {dangerous}",
                            ["OWASP-API:API3:2023", "CWE-915", "ISO-27001:A.8.25"], 8.3, 0.22,
                        ))
                if method == "get" and not has_path_id:
                    pnames = [p.get("name", "").lower() for p in op.get("parameters", []) if isinstance(p, dict)]
                    if not any(k in pnames for k in ("limit", "page", "offset", "size", "cursor", "take")):
                        findings.append(self._build_finding(
                            "API-DOS-001", f"OWASP API4:2023 Missing Pagination ({method.upper()} {path_url})",
                            "Collection endpoint lacks pagination bounds.", "Add bounded limit/cursor parameters.",
                            "MEDIUM", "CWE-400", rel_path, 1, f"{method.upper()} {path_url}",
                            ["OWASP-API:API4:2023", "NIST-800-53:SC-5", "ISO-27001:A.8.28"], 5.3, 0.03,
                        ))
                for p in op.get("parameters", []):
                    if isinstance(p, dict):
                        pname = p.get("name", "").lower()
                        if any(k in pname for k in ("url", "webhook", "callback", "redirect_uri")) and pname not in {"status", "id"}:
                            findings.append(self._build_finding(
                                "API-SSRF-001", f"OWASP API7:2023 Potential SSRF via '{p.get('name')}' ({method.upper()} {path_url})",
                                f"Endpoint accepts external URL parameter '{p.get('name')}'.", "Validate external URLs against allowlists.",
                                "HIGH", "CWE-918", rel_path, 1, f"Param: {p.get('name')} on {method.upper()} {path_url}",
                                ["OWASP-API:API7:2023", "OWASP:A10:2021", "ISO-27001:A.8.25"], 8.6, 0.34,
                            ))
        return findings

    def _extract_request_body_schema(self, op: Dict[str, Any], spec: Dict[str, Any]) -> Dict[str, Any]:
        rb = op.get("requestBody", {})
        if isinstance(rb, dict):
            content = rb.get("content", {})
            for media in ("application/json", "application/x-www-form-urlencoded"):
                if media in content:
                    return self._resolve_schema(content[media].get("schema", {}), spec)
        for p in op.get("parameters", []):
            if isinstance(p, dict) and p.get("in") == "body":
                return self._resolve_schema(p.get("schema", {}), spec)
        return {}

    def _resolve_schema(self, schema: Dict[str, Any], spec: Dict[str, Any]) -> Dict[str, Any]:
        ref = schema.get("$ref")
        if ref and isinstance(ref, str):
            curr: Any = spec
            for part in ref.lstrip("#/").split("/"):
                if isinstance(curr, dict) and part in curr:
                    curr = curr[part]
                else:
                    return schema
            return curr if isinstance(curr, dict) else schema
        return schema

    def _build_finding(self, rule_id: str, title: str, description: str, remediation: str, severity: str, cwe: str, file_path: str, line: int, snippet: str, standards: List[str], cvss: float, epss: float) -> Dict[str, Any]:
        prio = risk_engine.calculate_finding_priority(cvss_score=cvss, epss_score=epss, standards=standards)
        return {
            "type": "api", "id": rule_id, "rule_id": rule_id, "title": f"[{rule_id}] {title}",
            "description": description, "remediation": remediation, "severity": severity, "cwe_id": cwe,
            "cve_id": None, "language": "openapi", "file_path": file_path, "line_start": line, "line_end": line,
            "code_snippet": snippet[:200], "cvss_score": cvss,
            "cvss_vector": f"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:{'H' if severity in ['CRITICAL','HIGH'] else 'L'}/I:{'H' if severity in ['CRITICAL','HIGH'] else 'L'}/A:N",
            "epss_score": epss, "epss_percentile": 0.50, "composite_risk_score": prio["composite_risk_score"],
            "quadrant": prio["quadrant"], "urgency": prio["urgency"], "sla_days": prio["sla_days"],
            "standards": standards, "status": "open",
        }


class APIFuzzerEngine:
    """Simulated OpenAPI behavioral fuzzer (explicitly marked simulated=True per Spec Section 20)."""

    DEFAULT_TEST_ENDPOINTS = [
        {"method": "GET", "path": "/api/users/{id}", "summary": "Get user profile", "params": ["id"]},
        {"method": "POST", "path": "/api/users", "summary": "Create user", "params": ["username"]},
        {"method": "POST", "path": "/api/webhooks/subscribe", "summary": "Register webhook", "params": ["callback_url"]},
    ]

    def parse_openapi_spec(self, raw_spec: str) -> List[Dict[str, Any]]:
        try:
            data = json.loads(raw_spec)
            endpoints = []
            for path, methods in data.get("paths", {}).items():
                for method, details in methods.items():
                    if method.lower() in ("get", "post", "put", "delete", "patch"):
                        endpoints.append({"method": method.upper(), "path": path, "summary": details.get("summary", path), "params": [p.get("name") for p in details.get("parameters", []) if "name" in p]})
            return endpoints or self.DEFAULT_TEST_ENDPOINTS
        except Exception:
            return self.DEFAULT_TEST_ENDPOINTS

    def execute_fuzzing(self, openapi_content: Optional[str] = None, base_url: str = "http://127.0.0.1:8000") -> Dict[str, Any]:
        endpoints = self.parse_openapi_spec(openapi_content) if openapi_content else self.DEFAULT_TEST_ENDPOINTS
        findings = []
        for ep in endpoints:
            method, path = ep["method"], ep["path"]
            if "{id}" in path or "{project_id}" in path:
                findings.append({
                    "id": f"FUZZ-BOLA-{len(findings)+1:03d}", "simulated": True,
                    "owasp_category": "API1:2023 Broken Object Level Authorization (BOLA)",
                    "severity": "CRITICAL", "endpoint": f"{method} {path}",
                    "reproduction_curl": f"curl -X {method} '{base_url}{path}' -H 'Authorization: Bearer <token>'",
                    "remediation": "Enforce object-level ownership checks.",
                })
        return {"simulated": True, "endpoints_tested": len(endpoints), "findings": findings}


class APISpecDetector:
    id = "apispec.openapi"
    languages = {"openapi"}

    def detect(self, ctx: ScanContext) -> Iterable[RawFinding]:
        from nexus_detectors.registry import dict_to_raw_finding
        for item in APISecEngine().scan_directory(ctx.workspace_path):
            yield dict_to_raw_finding(item, engine=self.id, origin="api")
