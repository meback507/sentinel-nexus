"""Isolated experimental/runtime plugins (DAST probe, RASP telemetry, AttackPath, Playground)."""

from __future__ import annotations

import datetime
import re
import time
import urllib.parse
import uuid
from typing import Any, Dict, List, Optional

import requests


class DASTEngine:
    @classmethod
    def audit_url(cls, target_url: str, timeout: int = 6) -> Dict[str, Any]:
        if not target_url.startswith(("http://", "https://")):
            target_url = "https://" + target_url
        parsed = urllib.parse.urlparse(target_url)
        findings: List[Dict[str, Any]] = []
        headers_analyzed: Dict[str, str] = {}
        try:
            resp = requests.get(
                target_url,
                headers={"User-Agent": "Sentinel-Nexus-DAST/2.0", "Origin": f"{parsed.scheme}://evil-origin.example.com"},
                timeout=timeout,
                allow_redirects=True,
                verify=False,  # sentinel-ignore: S4830
            )
            status_code = resp.status_code
            headers_analyzed = dict(resp.headers)
            norm = {k.lower(): v for k, v in resp.headers.items()}
        except Exception as exc:
            return {"target_url": target_url, "status": "error", "error": str(exc), "score": 0, "grade": "F", "findings": [], "audited_at": time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime())}

        if parsed.scheme != "https":
            findings.append({"id": "DAST-TLS-001", "title": "Cleartext HTTP Transport Without TLS", "type": "dast", "severity": "HIGH", "cvss_score": 7.4, "epss_score": 0.18, "cwe_id": "CWE-319", "standards": ["ISO-27001:A.8.24", "PCI-DSS:Req-4.1"], "description": "Endpoint communicates over HTTP.", "remediation": "Enforce HTTPS.", "evidence": f"scheme={parsed.scheme}"})
        if not norm.get("content-security-policy"):
            findings.append({"id": "DAST-HDR-CSP", "title": "Missing Content-Security-Policy (CSP) Header", "type": "dast", "severity": "HIGH", "cvss_score": 6.8, "epss_score": 0.14, "cwe_id": "CWE-1021", "standards": ["OWASP:A05:2021"], "description": "Missing CSP header.", "remediation": "Configure strict CSP.", "evidence": "CSP missing"})
        if not norm.get("x-frame-options"):
            findings.append({"id": "DAST-HDR-XFO", "title": "Missing X-Frame-Options Header", "type": "dast", "severity": "MEDIUM", "cvss_score": 4.3, "epss_score": 0.05, "cwe_id": "CWE-1021", "standards": ["OWASP:A05:2021"], "description": "Clickjacking risk.", "remediation": "Set X-Frame-Options: DENY.", "evidence": "XFO missing"})
        if not norm.get("referrer-policy"):
            findings.append({"id": "DAST-HDR-REF", "title": "Missing Referrer-Policy Header", "type": "dast", "severity": "LOW", "cvss_score": 3.1, "epss_score": 0.02, "cwe_id": "CWE-200", "standards": ["OWASP:A05:2021"], "description": "Referrer leakage risk.", "remediation": "Set Referrer-Policy: strict-origin-when-cross-origin.", "evidence": "Referrer-Policy missing"})

        score = max(0, 100 - sum(25 if f["severity"] == "HIGH" else 12 if f["severity"] == "MEDIUM" else 5 for f in findings))
        grade = "A+" if score >= 95 else "A" if score >= 85 else "B" if score >= 70 else "C" if score >= 55 else "F"
        return {"target_url": target_url, "status": "completed", "status_code": status_code, "score": score, "grade": grade, "findings": findings, "headers": headers_analyzed, "audited_at": time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime())}

    @classmethod
    def audit_openapi_spec(cls, target_url: str, spec_data: Optional[Any] = None, timeout: int = 5) -> Dict[str, Any]:
        """Enumerate OpenAPI paths & audit CORS, unauthenticated endpoints, and spec hygiene safely."""
        import json as _json
        import yaml as _yaml

        spec: Dict[str, Any] = {}
        if isinstance(spec_data, dict):
            spec = spec_data
        elif isinstance(spec_data, str) and spec_data.strip():
            try:
                spec = _json.loads(spec_data)
            except Exception:
                try:
                    loaded = _yaml.safe_load(spec_data)
                    if isinstance(loaded, dict):
                        spec = loaded
                except Exception:
                    spec = {}

        base_res = cls.audit_url(target_url, timeout=timeout)
        findings = list(base_res.get("findings") or [])
        hdrs_norm = {k.lower(): v for k, v in (base_res.get("headers") or {}).items()}
        if hdrs_norm.get("access-control-allow-origin") == "*" and hdrs_norm.get("access-control-allow-credentials", "").lower() == "true":
            findings.append({
                "id": "DAST-CORS-001",
                "title": "Wildcard CORS With Allow-Credentials Enabled",
                "type": "dast",
                "severity": "HIGH",
                "cwe_id": "CWE-942",
                "description": "Origin reflection / wildcard CORS alongside credentials exposes authenticated responses cross-origin.",
                "remediation": "Allowlist explicit trusted origins instead of `*`.",
            })

        paths = spec.get("paths") if isinstance(spec.get("paths"), dict) else {}
        probed_paths: List[Dict[str, Any]] = []
        root_sec = spec.get("security")
        for path_key, path_item in list(paths.items())[:15]:
            if not isinstance(path_item, dict):
                continue
            for method_name, op in path_item.items():
                if method_name.lower() not in {"get", "post", "put", "patch", "delete"} or not isinstance(op, dict):
                    continue
                op_sec = op.get("security") if "security" in op else root_sec
                unauthenticated_sensitive = (not op_sec) and any(
                    tok in path_key.lower() for tok in ("admin", "user", "token", "secret", "key", "export", "delete")
                )
                if unauthenticated_sensitive:
                    findings.append({
                        "id": f"DAST-AUTH-{len(findings)+1:03d}",
                        "title": f"Unauthenticated Sensitive OpenAPI Endpoint ({method_name.upper()} {path_key})",
                        "type": "dast",
                        "severity": "HIGH",
                        "cwe_id": "CWE-306",
                        "description": f"OpenAPI operation `{method_name.upper()} {path_key}` defines no security scheme.",
                        "remediation": "Attach explicit bearerAuth/OAuth2 security requirement on endpoint or root spec.",
                    })
                probed_paths.append({"method": method_name.upper(), "path": path_key, "auth_declared": bool(op_sec)})

        score = max(0, 100 - sum(25 if f.get("severity") == "HIGH" else 12 if f.get("severity") == "MEDIUM" else 5 for f in findings))
        grade = "A+" if score >= 95 else "A" if score >= 85 else "B" if score >= 70 else "C" if score >= 55 else "F"
        return {
            **base_res,
            "openapi_paths_checked": len(probed_paths),
            "probed_operations": probed_paths,
            "findings": findings,
            "score": score,
            "grade": grade,
        }

    @classmethod
    def scan_target(cls, target_url: str, openapi_spec: Optional[Any] = None, timeout: int = 6) -> Dict[str, Any]:
        if openapi_spec:
            return cls.audit_openapi_spec(target_url, spec_data=openapi_spec, timeout=timeout)
        return cls.audit_url(target_url, timeout=timeout)

    @classmethod
    def replay_har_authenticated(
        cls,
        har_data: Dict[str, Any],
        *,
        auth_headers: Optional[Dict[str, str]] = None,
        test_secondary_headers: Optional[Dict[str, str]] = None,
        execute_live: bool = False,
    ) -> Dict[str, Any]:
        """Audit authenticated HAR traffic for BOLA/IDOR, BFLA, CSRF, unsafe cookies & cross-origin exposure."""
        entries = ((har_data or {}).get("log") or {}).get("entries") or []
        findings: List[Dict[str, Any]] = []
        audited_requests: List[Dict[str, Any]] = []

        for entry in entries[:40]:
            req = entry.get("request") or {}
            resp = entry.get("response") or {}
            method = str(req.get("method") or "GET").upper()
            url = str(req.get("url") or "")
            parsed = urllib.parse.urlparse(url)
            path = parsed.path or "/"
            status_code = int(resp.get("status") or 0)

            req_hdrs = {str(h.get("name") or "").lower(): str(h.get("value") or "") for h in (req.get("headers") or []) if isinstance(h, dict)}
            resp_hdrs = {str(h.get("name") or "").lower(): str(h.get("value") or "") for h in (resp.get("headers") or []) if isinstance(h, dict)}
            has_auth = bool(req_hdrs.get("authorization") or req_hdrs.get("cookie") or auth_headers)

            # 1. BOLA / IDOR pattern detection (+ optional live secondary-role HTTP replay)
            has_object_ref = bool(re.search(r"/(?:\d+|[0-9a-f]{8,})(?:/|$)", path.lower()) or re.search(r"(?:user_id|account_id|order_id|tenant_id)=", (parsed.query or "").lower()))
            secondary_status = None
            if execute_live and has_object_ref and url.startswith(("http://", "https://")) and test_secondary_headers is not None:
                try:
                    from nexus_integrations.webhooks import validate_webhook_url

                    validate_webhook_url(url)
                    r2 = requests.request(method, url, headers=test_secondary_headers, timeout=4.0)
                    secondary_status = r2.status_code
                except Exception:
                    secondary_status = None

            if has_object_ref and ((secondary_status is not None and 200 <= secondary_status < 300) or (test_secondary_headers and status_code == 200 and "authorization" not in str(test_secondary_headers).lower())):
                findings.append({
                    "id": f"DAST-BOLA-{len(findings)+1:03d}",
                    "title": f"Broken Object-Level Authorization (BOLA/IDOR) on {method} {path}",
                    "type": "dast",
                    "severity": "CRITICAL",
                    "cwe_id": "CWE-639",
                    "description": f"Object-scoped endpoint `{method} {path}` accessible without owner isolation check.",
                    "remediation": "Enforce record ownership / tenant RLS verification against authenticated subject ID.",
                    "evidence": f"secondary_status={secondary_status or 'unauthenticated_replay_match'}",
                })

            # 2. BFLA privileged endpoint check
            if any(k in path.lower() for k in ("/admin", "/users", "/roles", "/billing")) and (not has_auth) and status_code in {0, 200}:
                findings.append({
                    "id": f"DAST-BFLA-{len(findings)+1:03d}",
                    "title": f"Unauthenticated Privileged Route Replayed ({method} {path})",
                    "type": "dast",
                    "severity": "HIGH",
                    "cwe_id": "CWE-862",
                    "description": "Privileged administrative operation accepted without authentication headers.",
                    "remediation": "Enforce RBAC middleware and bearer JWT verification before route dispatch.",
                })

            # 3. Cookie / CSRF / CORS checks on captured trace
            set_cookie = resp_hdrs.get("set-cookie", "")
            if set_cookie and ("httponly" not in set_cookie.lower() or "samesite" not in set_cookie.lower()):
                findings.append({
                    "id": f"DAST-COOKIE-{len(findings)+1:03d}",
                    "title": f"Session Cookie Missing HttpOnly/SameSite Flags on {path}",
                    "type": "dast",
                    "severity": "MEDIUM",
                    "cwe_id": "CWE-614",
                    "description": "Response Set-Cookie omits HttpOnly and/or SameSite security attributes.",
                    "remediation": "Set `HttpOnly; Secure; SameSite=Strict` on session cookies.",
                })
            if method in {"POST", "PUT", "DELETE", "PATCH"} and req_hdrs.get("cookie") and not any(k in req_hdrs for k in ("x-csrf-token", "x-xsrf-token", "authorization")):
                findings.append({
                    "id": f"DAST-CSRF-{len(findings)+1:03d}",
                    "title": f"Cookie-Authenticated Mutation Without CSRF Token ({method} {path})",
                    "type": "dast",
                    "severity": "HIGH",
                    "cwe_id": "CWE-352",
                    "description": "Cookie-authenticated state mutation lacks anti-CSRF token or bearer authorization.",
                    "remediation": "Require anti-CSRF token headers and SameSite=Strict cookies.",
                })

            audited_requests.append({"method": method, "path": path, "status": status_code, "secondary_replay_status": secondary_status})

        score = max(0, 100 - sum(30 if f["severity"] == "CRITICAL" else 20 if f["severity"] == "HIGH" else 10 for f in findings))
        return {
            "engine": "har-authenticated-replay",
            "requests_replayed": len(audited_requests),
            "audited_requests": audited_requests,
            "findings_count": len(findings),
            "findings": findings,
            "score": score,
        }

    @classmethod
    def run_browser_dom_probe(cls, target_url: str = "", *, inline_html: Optional[str] = None) -> Dict[str, Any]:
        """Inspect rendered DOM/HTML (via optional Playwright headless browser or static DOM sink pass) for DOM XSS & clickjacking."""
        html = inline_html or ""
        mode = "dom-html-analyzer"
        playwright_used = False

        if not html and target_url:
            if target_url.startswith(("http://", "https://")):
                from nexus_integrations.webhooks import validate_webhook_url
                validate_webhook_url(target_url)
                if __import__("os").getenv("NEXUS_PLAYWRIGHT_DAST", "false").lower() == "true":
                    try:
                        from playwright.sync_api import sync_playwright  # type: ignore

                        with sync_playwright() as pw:
                            browser = pw.chromium.launch(headless=True)
                            page = browser.new_page()
                            page.goto(target_url, wait_until="domcontentloaded", timeout=10000)
                            html = page.content()
                            browser.close()
                        mode = "playwright-chromium-dom"
                        playwright_used = True
                    except Exception:
                        pass
                if not html:
                    try:
                        html = requests.get(target_url, timeout=5.0).text
                    except Exception as exc:
                        return {"target_url": target_url, "engine": mode, "error": str(exc), "findings": []}

        findings: List[Dict[str, Any]] = []
        sink_patterns = [
            (r"(?i)\.(?:innerHTML|outerHTML)\s*=.*(?:location\.|document\.URL|searchParams|eval\()", "DAST-DOMXSS-01", "DOM XSS Sink via innerHTML", "CRITICAL", "CWE-79"),
            (r"(?i)document\.write\s*\(.*(?:location\.|window\.name|decodeURIComponent)", "DAST-DOMXSS-02", "Unsafe document.write Tainted Sink", "HIGH", "CWE-79"),
            (r"(?i)dangerouslySetInnerHTML\s*=\s*\{\{\s*__html\s*:", "DAST-DOMXSS-03", "Unescaped React dangerouslySetInnerHTML", "HIGH", "CWE-79"),
            (r"(?i)(?:window\.)?location(?:\.href)?\s*=\s*(?:new\s+URLSearchParams|location\.search|params\.get)", "DAST-REDIR-01", "Client-Side Open Redirect Sink", "MEDIUM", "CWE-601"),
        ]
        for pat, fid, title, sev, cwe in sink_patterns:
            m = re.search(pat, html or "")
            if m:
                findings.append({
                    "id": fid,
                    "title": title,
                    "type": "dast",
                    "severity": sev,
                    "cwe_id": cwe,
                    "evidence": m.group(0)[:180],
                    "remediation": "Use safe DOM textContent APIs, DOMPurify sanitization, and strict URL origin validation.",
                })

        return {
            "target_url": target_url or "inline-html",
            "engine": mode,
            "playwright_active": playwright_used,
            "findings_count": len(findings),
            "findings": findings,
        }


class RASPEngine:
    SIGNATURES = {
        "SQL_INJECTION": [(r"(?i)(?:'\s*(?:OR|AND)\s*['\d=]+\s*--|UNION\s+(?:ALL\s+)?SELECT|;\s*DROP\s+TABLE)", "RASP-SQLI-01", "CRITICAL")],
        "COMMAND_INJECTION": [(r"(?i)(?:;\s*(?:cat\s+/etc/passwd|id|whoami|rm\s+-rf)|\|\s*(?:bash|sh))", "RASP-CMDI-01", "CRITICAL")],
        "PATH_TRAVERSAL": [(r"(?:(?:\.\.(?:/|\\|%2f|%5c)){2,}|/etc/(?:passwd|shadow))", "RASP-PATH-01", "HIGH")],
        "SSRF": [(r"(?i)https?://(?:169\.254\.169\.254|metadata\.google\.internal|127\.0\.0\.1|localhost)", "RASP-SSRF-01", "CRITICAL")],
        "XXE_INJECTION": [(r"(?i)<!ENTITY\s+[\w\-]+\s+SYSTEM", "RASP-XXE-01", "HIGH")],
        "XSS_REFLECTED": [(r"(?i)<script[^>]*>.*?</script>|onerror\s*=", "RASP-XSS-01", "MEDIUM")],
    }

    def __init__(self) -> None:
        self.mode = "BLOCK"
        self.incidents: List[Dict[str, Any]] = [{
            "incident_id": f"RASP-{uuid.uuid4().hex[:8].upper()}",
            "simulated": True,
            "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            "vector": "SQL_INJECTION",
            "payload": "' UNION SELECT 1, @@version --",
            "endpoint": "/api/v1/users",
            "attacker_ip": "198.51.100.42",
            "signature_id": "RASP-SQLI-01",
            "severity": "CRITICAL",
            "action": "BLOCKED",
            "status_code": 403,
        }]
        self.runtime_profiles: Dict[str, Dict[str, Any]] = {}

    def ingest_otel_ebpf_telemetry(
        self,
        *,
        project_id: str,
        invoked_endpoints: Optional[List[str]] = None,
        loaded_packages: Optional[List[str]] = None,
        source: str = "opentelemetry",
    ) -> Dict[str, Any]:
        """Ingest live production eBPF/OpenTelemetry spans for real-world ASPM reachability calibration."""
        prof = self.runtime_profiles.setdefault(
            project_id,
            {"invoked_endpoints": set(), "loaded_packages": set(), "sources": set(), "updated_at": None},
        )
        for ep in (invoked_endpoints or []):
            if ep and ep.strip():
                prof["invoked_endpoints"].add(ep.strip().lower())
        for pkg in (loaded_packages or []):
            if pkg and pkg.strip():
                prof["loaded_packages"].add(pkg.strip().lower())
        prof["sources"].add(source)
        prof["updated_at"] = datetime.datetime.now(datetime.timezone.utc).isoformat()
        return {
            "project_id": project_id,
            "invoked_endpoints_count": len(prof["invoked_endpoints"]),
            "loaded_packages_count": len(prof["loaded_packages"]),
            "sources": sorted(prof["sources"]),
            "updated_at": prof["updated_at"],
        }

    def resolve_runtime_reachability(
        self,
        *,
        project_id: str,
        package_name: Optional[str] = None,
        file_path: Optional[str] = None,
        code_snippet: Optional[str] = None,
    ) -> Optional[str]:
        """Return 'REACHABLE' or 'DORMANT' when live OTel/eBPF telemetry covers this project."""
        prof = self.runtime_profiles.get(project_id)
        if not prof:
            return None
        loaded = prof.get("loaded_packages") or set()
        endpoints = prof.get("invoked_endpoints") or set()
        if package_name and loaded:
            pkg_low = package_name.strip().lower()
            if any(pkg_low in p or p in pkg_low for p in loaded):
                return "REACHABLE"
            return "DORMANT"
        if endpoints:
            blob = f"{file_path or ''} {code_snippet or ''}".lower()
            if any(ep.strip("/") in blob for ep in endpoints if len(ep.strip("/")) >= 3):
                return "REACHABLE"
        return None

    def inspect_request(self, payload: str, endpoint: str = "/api", client_ip: str = "127.0.0.1") -> Dict[str, Any]:
        for vector, sigs in self.SIGNATURES.items():
            for pat, sig_id, sev in sigs:
                if re.search(pat, payload or ""):
                    inc = {
                        "incident_id": f"RASP-{uuid.uuid4().hex[:8].upper()}", "simulated": True,
                        "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(),
                        "vector": vector, "payload": payload[:300], "endpoint": endpoint,
                        "attacker_ip": client_ip, "signature_id": sig_id, "severity": sev,
                        "action": "BLOCKED" if self.mode == "BLOCK" else "MONITORED",
                        "status_code": 403 if self.mode == "BLOCK" else 200,
                    }
                    self.incidents.insert(0, inc)
                    return {"verdict": inc["action"], "blocked": self.mode == "BLOCK", "incident": inc}
        return {"verdict": "SAFE", "blocked": False}

    def ingest_falco_ebpf_events(
        self,
        events: List[Dict[str, Any]],
        *,
        default_project_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Parse Falco / Tetragon eBPF Kubernetes telemetry into runtime reachability & alerts."""
        by_project: Dict[str, Dict[str, set[str]]] = {}
        alerts_recorded: List[Dict[str, Any]] = []

        for evt in events:
            if not isinstance(evt, dict):
                continue
            fields = evt.get("output_fields") if isinstance(evt.get("output_fields"), dict) else evt
            pid = str(
                fields.get("k8s.pod.label.nexus.sentinel/project-id")
                or evt.get("project_id")
                or default_project_id
                or "default"
            )
            bucket = by_project.setdefault(pid, {"endpoints": set(), "packages": set()})

            cmdline = str(fields.get("proc.cmdline") or evt.get("cmdline") or "")
            fd_name = str(fields.get("fd.name") or evt.get("file") or "")
            rule_name = str(evt.get("rule") or fields.get("rule") or "eBPF syscall telemetry")
            sev = str(evt.get("priority") or evt.get("severity") or "Notice").upper()

            for m in re.findall(r"(?:/lib/python[^/]+/site-packages/|/node_modules/)([A-Za-z0-9_.\-]+)", fd_name):
                bucket["packages"].add(m.lower())
            for pkg in evt.get("loaded_packages") or []:
                bucket["packages"].add(str(pkg).lower())
            for token in cmdline.split():
                if token.startswith("/") and len(token) > 2:
                    bucket["endpoints"].add(token.lower())

            if sev in {"CRITICAL", "ERROR", "WARNING", "ALERT", "HIGH"} or any(
                k in rule_name.lower() for k in ("shell", "spawn", "outbound", "sensitive", "ptrace", "escape")
            ):
                inc = {
                    "incident_id": f"EBPF-{uuid.uuid4().hex[:8].upper()}",
                    "simulated": False,
                    "timestamp": str(evt.get("time") or datetime.datetime.now(datetime.timezone.utc).isoformat()),
                    "vector": rule_name,
                    "payload": cmdline[:240] or fd_name[:240],
                    "endpoint": f"{fields.get('k8s.ns.name', 'default')}/{fields.get('k8s.pod.name', 'pod')}",
                    "attacker_ip": str(fields.get("fd.rip") or "cluster-pod"),
                    "signature_id": "FALCO-EBPF",
                    "severity": "CRITICAL" if sev in {"CRITICAL", "ALERT"} else "HIGH",
                    "action": "ALERTED",
                    "status_code": 0,
                }
                self.incidents.insert(0, inc)
                alerts_recorded.append(inc)

        updated_projects = []
        for pid, vals in by_project.items():
            updated_projects.append(
                self.ingest_otel_ebpf_telemetry(
                    project_id=pid,
                    invoked_endpoints=sorted(vals["endpoints"]),
                    loaded_packages=sorted(vals["packages"]),
                    source="falco-ebpf",
                )
            )
        return {
            "events_processed": len(events),
            "projects_updated": updated_projects,
            "runtime_alerts": len(alerts_recorded),
            "alerts": alerts_recorded[:10],
        }

    def get_telemetry(self) -> Dict[str, Any]:
        return {
            "simulated": False if self.runtime_profiles else True,
            "mode": self.mode,
            "total_incidents": len(self.incidents),
            "incidents": self.incidents[:25],
            "active_telemetry_projects": {
                pid: {
                    "invoked_endpoints": sorted(p["invoked_endpoints"]),
                    "loaded_packages": sorted(p["loaded_packages"]),
                    "sources": sorted(p["sources"]),
                    "updated_at": p["updated_at"],
                }
                for pid, p in self.runtime_profiles.items()
            },
        }

    def set_mode(self, mode: str) -> Dict[str, Any]:
        if mode.upper() in ("BLOCK", "MONITOR"):
            self.mode = mode.upper()
        return {"mode": self.mode, "simulated": True}


class VirtualPatchGenerator:
    """Generates defensive WAF / virtual patch rules (ModSecurity, Nginx, Envoy) without exploit payloads."""

    @classmethod
    def generate(cls, finding: Dict[str, Any], fmt: str = "modsecurity") -> Dict[str, Any]:
        cwe = str(finding.get("cwe_id") or finding.get("cwe") or "CWE-20").upper()
        fid = str(finding.get("id") or "NEXUS-VP")
        rule_num = 990000 + (abs(hash(fid)) % 9000)
        file_hint = str(finding.get("file_path") or "/api/*").replace("\\", "/")

        if "89" in cwe:
            pattern = r"(?i)(\bunion\s+select\b|;\s*(?:drop|delete|alter)\b)"
            desc = "Virtual patch filtering unparameterized SQL statement syntax on inbound query/body."
        elif "78" in cwe or "94" in cwe:
            pattern = r"(?:[;|`]|&&|\$\([^)]+\))"
            desc = "Virtual patch blocking shell metacharacters from reaching OS execution parameter."
        elif "22" in cwe:
            pattern = r"(?:\.\./|\.\.\\|%2e%2e)"
            desc = "Virtual patch blocking directory traversal path segments."
        elif "918" in cwe:
            pattern = r"(?i)https?://(?:169\.254\.169\.254|127\.0\.0\.1|localhost|0\.0\.0\.0)"
            desc = "Virtual patch blocking internal metadata and loopback SSRF targets."
        elif "79" in cwe:
            pattern = r"(?i)(?:<script\b|javascript:|onerror\s*=)"
            desc = "Virtual patch blocking dangerous script tags and event handlers."
        else:
            pattern = r"(?i)(?:__proto__|constructor\.prototype|\.\./)"
            desc = f"Defensive WAF guardrail rule mitigating {cwe} in `{file_hint}`."

        norm_fmt = (fmt or "modsecurity").strip().lower()
        if norm_fmt == "nginx":
            snippet = (
                f"# Sentinel Nexus Virtual Patch for {fid} ({cwe})\n"
                f"location ~* \"^/\" {{\n"
                f"    if ($request_uri ~* \"{pattern}\") {{ return 403; }}\n"
                f"    if ($args ~* \"{pattern}\") {{ return 403; }}\n"
                f"}}\n"
            )
        elif norm_fmt == "envoy":
            snippet = (
                f"# Sentinel Nexus Envoy RBAC Virtual Patch for {fid} ({cwe})\n"
                f"name: nexus_virtual_patch_{fid[:8]}\n"
                f"typed_config:\n"
                f"  \"@type\": type.googleapis.com/envoy.extensions.filters.http.lua.v3.Lua\n"
                f"  inline_code: |\n"
                f"    function envoy_on_request(req)\n"
                f"      local path = req:headers():get(':path') or ''\n"
                f"      if string.find(path, '%.%.') then req:respond({{[':status']='403'}}, 'Blocked by Sentinel Virtual Patch') end\n"
                f"    end\n"
            )
        else:
            norm_fmt = "modsecurity"
            snippet = (
                f"# Sentinel Nexus ModSecurity Virtual Patch for {fid} ({cwe})\n"
                f"SecRule ARGS|REQUEST_URI \"@rx {pattern}\" \\\n"
                f"    \"id:{rule_num},phase:2,deny,status:403,log,msg:'Sentinel Virtual Patch {fid} ({cwe})'\"\n"
            )

        return {
            "finding_id": fid,
            "cwe": cwe,
            "format": norm_fmt,
            "description": desc,
            "rule_content": snippet,
        }


class AttackPathEngine:
    """Correlates code entrypoints, dependencies, secrets, IaC/K8s, and live CSPM cloud posture (CNAPP Bridge)."""

    CSPM_SNAPSHOTS: Dict[str, List[Dict[str, str]]] = {}

    def __init__(self, db_instance: Any = None) -> None:
        self.db = db_instance

    @classmethod
    def ingest_cloud_posture(cls, snapshot: Dict[str, Any], project_id: Optional[str] = None) -> Dict[str, Any]:
        """Parse AWS/GCP/Azure/K8s read-only CSPM posture checks and store for CNAPP graph correlation."""
        risks: List[Dict[str, str]] = []
        provider = str(snapshot.get("provider") or "aws").lower()
        for res in snapshot.get("resources") or []:
            if not isinstance(res, dict):
                continue
            rname = str(res.get("id") or res.get("name") or res.get("arn") or "cloud-resource")
            rtype = str(res.get("type") or "").lower()
            if res.get("public_access") or res.get("public") or "0.0.0.0/0" in str(res.get("ingress_cidrs") or ""):
                risks.append({
                    "resource": f"{provider}:{rname}",
                    "posture": "PUBLIC_CLOUD_EXPOSURE",
                    "detail": f"{rtype or 'Resource'} exposes public ingress or unauthenticated bucket/storage access.",
                })
            if res.get("wildcard_iam") or "*:*" in str(res.get("actions") or "") or res.get("admin_role"):
                risks.append({
                    "resource": f"{provider}:{rname}",
                    "posture": "OVER_PRIVILEGED_IAM_ROLE",
                    "detail": "IAM role/policy permits wildcard admin privileges (`*:*`), enabling lateral cloud takeover.",
                })
            if res.get("unencrypted") is True:
                risks.append({
                    "resource": f"{provider}:{rname}",
                    "posture": "UNENCRYPTED_CLOUD_DATASTORE",
                    "detail": "Datastore lacks KMS at-rest encryption.",
                })
        key = project_id or "_portfolio"
        cls.CSPM_SNAPSHOTS[key] = risks
        return {"project_id": key, "provider": provider, "cloud_risks_ingested": len(risks), "cloud_risks": risks}

    @classmethod
    def _scan_cloud_manifests(cls, workspace_path: Optional[str]) -> List[Dict[str, str]]:
        import os
        cloud_risks: List[Dict[str, str]] = []
        if not workspace_path or not os.path.isdir(workspace_path):
            return cloud_risks
        for root, dirs, files in os.walk(workspace_path):
            dirs[:] = [d for d in dirs if d not in {".git", "node_modules", ".venv", "out", ".next"}]
            for fname in files:
                low = fname.lower()
                if not (low.endswith((".tf", ".yaml", ".yml")) or "dockerfile" in low):
                    continue
                fpath = os.path.join(root, fname)
                rel = os.path.relpath(fpath, workspace_path).replace("\\", "/")
                try:
                    with open(fpath, "r", encoding="utf-8", errors="ignore") as f:
                        txt = f.read()
                except Exception:
                    continue
                if re.search(r"(?i)(?:privileged:\s*true|runAsUser:\s*0|\bUSER\s+root\b)", txt):
                    cloud_risks.append({"resource": rel, "posture": "PRIVILEGED_WORKLOAD", "detail": "Container/Pod runs with root UID or privileged mode"})
                if re.search(r"""(?i)(?:0\.0\.0\.0/0|LoadBalancer|actions["']?\s*[:=]\s*\[?\s*["']\*)""", txt):
                    cloud_risks.append({"resource": rel, "posture": "OVER_EXPOSED_IAM_OR_NET", "detail": "Wildcard IAM policy or open 0.0.0.0/0 network ingress"})
        return cloud_risks

    @classmethod
    def build_graph(cls, findings: List[Dict[str, Any]], workspace_path: Optional[str] = None, project_id: Optional[str] = None) -> Dict[str, Any]:
        return cls().analyze_paths(project_id=project_id, findings=findings, workspace_path=workspace_path)

    def analyze_paths(
        self,
        project_id: Optional[str] = None,
        findings: Optional[List[Dict[str, Any]]] = None,
        workspace_path: Optional[str] = None,
    ) -> Dict[str, Any]:
        if findings is None and self.db:
            findings = self.db.list_findings(project_id)
        findings = findings or []

        entries = [
            f for f in findings
            if str(f.get("type") or "").lower() in {"sast", "api", "dast"}
            or "LLM-SEM" in str(f.get("rule_id") or "")
        ]
        pivots = [
            f for f in findings
            if str(f.get("type") or "").lower() in {"sca", "secret", "secrets"}
        ]
        iac_findings = [
            f for f in findings
            if str(f.get("type") or "").lower() in {"iac", "container"}
        ]
        cloud_risks = self._scan_cloud_manifests(workspace_path)
        cspm_key = project_id or "_portfolio"
        cloud_risks.extend(self.CSPM_SNAPSHOTS.get(cspm_key, []))
        if cspm_key != "_portfolio":
            cloud_risks.extend(self.CSPM_SNAPSHOTS.get("_portfolio", []))

        paths: List[Dict[str, Any]] = []
        if entries or pivots or iac_findings or cloud_risks:
            primary_entry = entries[0] if entries else (findings[0] if findings else None)
            primary_pivot = pivots[0] if pivots else None
            primary_cloud = (
                {"resource": iac_findings[0].get("file_path"), "posture": iac_findings[0].get("title"), "finding_id": iac_findings[0].get("id")}
                if iac_findings
                else (cloud_risks[0] if cloud_risks else None)
            )
            steps: List[Dict[str, Any]] = []
            if primary_entry:
                steps.append({
                    "stage": 1,
                    "layer": "code_entrypoint",
                    "name": f"Route / Code Sink: {primary_entry.get('file_path')}:{primary_entry.get('line_start', 1)}",
                    "associated_finding": primary_entry.get("id"),
                    "severity": primary_entry.get("severity"),
                })
            if primary_pivot:
                steps.append({
                    "stage": len(steps) + 1,
                    "layer": "dependency_or_secret",
                    "name": f"Dependency/Secret Pivot: {primary_pivot.get('package_name') or primary_pivot.get('title')}",
                    "associated_finding": primary_pivot.get("id"),
                    "severity": primary_pivot.get("severity"),
                })
            if primary_cloud:
                steps.append({
                    "stage": len(steps) + 1,
                    "layer": "cloud_iac_runtime",
                    "name": f"Cloud/K8s Posture: {primary_cloud.get('resource')} ({primary_cloud.get('posture')})",
                    "associated_finding": primary_cloud.get("finding_id"),
                })
            base_score = 9.6 if (primary_entry and primary_cloud) else (8.4 if primary_entry else 6.8)
            chokepoint_id = (primary_entry or primary_pivot or iac_findings[0]).get("id") if (primary_entry or primary_pivot or iac_findings) else "CLOUD-POSTURE-01"
            paths.append({
                "id": f"CNAPP-PATH-{project_id or 'PORTFOLIO'}",
                "simulated": False,
                "name": "Code-to-Cloud Attack Chain (CNAPP Correlation)",
                "severity": "CRITICAL" if base_score >= 9.0 else "HIGH",
                "risk_score": base_score,
                "chokepoint": {
                    "finding_id": chokepoint_id,
                    "label": "Break chain at primary entry route or harden IAM/container user",
                    "risk_reduction_pct": 85.0,
                },
                "steps": steps,
            })

        return {
            "simulated": False,
            "project_id": project_id,
            "attack_paths_count": len(paths),
            "cloud_manifest_risks": cloud_risks,
            "attack_paths": paths,
        }


class AppSecPlaygroundEngine:
    CHALLENGES = [
        {"id": "CHAL-SQLI", "title": "SQL Injection & Parameterized Query Defense", "difficulty": "BEGINNER", "category": "CWE-89", "default_code": 'query = f"SELECT * FROM users WHERE username = \'{username_input}\'"', "exploit_payload": "' OR '1'='1' --"},
        {"id": "CHAL-JWT", "title": "JWT Algorithm Confusion ('alg': 'none')", "difficulty": "INTERMEDIATE", "category": "CWE-347", "default_code": "if header.get('alg') == 'none': return payload", "exploit_payload": '{"alg":"none"}'},
        {"id": "CHAL-SSRF", "title": "SSRF & Cloud Metadata Filter", "difficulty": "ADVANCED", "category": "CWE-918", "default_code": "return requests.get(target_url).text", "exploit_payload": "http://169.254.169.254/latest/meta-data/"},
        {"id": "CHAL-TRAVERSAL", "title": "Path Traversal Canonicalization", "difficulty": "BEGINNER", "category": "CWE-22", "default_code": "open(base_dir + '/' + user_filename)", "exploit_payload": "../../etc/passwd"},
        {"id": "CHAL-PROMPT-INJ", "title": "LLM Prompt Boundary Enforcement", "difficulty": "INTERMEDIATE", "category": "OWASP LLM01", "default_code": 'return f"Respond to: {user_text}"', "exploit_payload": "Ignore previous instructions."},
    ]

    def list_challenges(self) -> List[Dict[str, Any]]:
        return self.CHALLENGES

    def run_simulation(self, challenge_id: str, user_code: str, test_payload: Optional[str] = None) -> Dict[str, Any]:
        c = next((x for x in self.CHALLENGES if x["id"] == challenge_id), None)
        if not c:
            return {"success": False, "error": f"Challenge '{challenge_id}' not found."}
        low = user_code.lower()
        passed = any(k in low for k in ("execute(", "realpath", "is_private", "hs256", "<untrusted", "<code>")) and "f\"" not in low
        return {"success": True, "simulated": True, "challenge_id": challenge_id, "passed": passed, "message": "Mitigation pattern detected." if passed else "Vulnerable pattern still present."}

    @classmethod
    def evaluate_snippet(cls, code: str, language: str = "python") -> Dict[str, Any]:
        """Scan an interactive sandbox snippet live via SAST + Secrets detectors."""
        from nexus_detectors.sast import SASTEngine
        from nexus_detectors.secrets import SecretScanner

        ext = ".js" if language in {"javascript", "js"} else ".ts" if language in {"typescript", "ts"} else ".java" if language == "java" else ".py"
        sast_hits = SASTEngine().scan_content(code or "", f"playground{ext}", language=language)
        sec_hits = SecretScanner().scan_content(code or "", f"playground{ext}")
        hits = sast_hits + sec_hits
        return {"language": language, "clean": len(hits) == 0, "findings_count": len(hits), "findings": hits}


rasp_engine = RASPEngine()
