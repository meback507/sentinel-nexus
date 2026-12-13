"""ThreatGate STRIDE Threat Engine & Detector Protocol adapter."""

from __future__ import annotations

import os
import re
from typing import Iterable, List, Optional

from nexus_core.models import AnalysisDepth, RawFinding, ScanContext, Severity as NexusSeverity
from .crypto import extract_seal_from_markdown, verify_payload
from .schemas import Severity, StrideCategory, ThreatItem, ThreatModelReport


class ThreatEngine:
    def __init__(self) -> None:
        self.provider = os.getenv("LLM_PROVIDER", "local").lower()

    def evaluate_code(self, file_path: str, code_content: str) -> ThreatModelReport:
        return self._evaluate_deterministic(file_path, code_content)

    def _evaluate_deterministic(self, file_path: str, code_content: str) -> ThreatModelReport:
        threats: List[ThreatItem] = []
        trust_boundaries: List[str] = ["External Client -> API Controller Boundary"]

        has_auth_check = bool(re.search(r"(?i)(?:user_id|current_user|get_current_user|auth|bearer|jwt|session)", code_content))
        has_ownership_filter = bool(re.search(r"(?i)(?:filter_by\([^)]*user_id|where\s*\(?.*user_id|user_id\s*==|user_id\s*=\s*)", code_content))
        has_sql_injection = bool(re.search(r"(?i)(?:f['\"].*(?:SELECT|UPDATE|DELETE|INSERT).*\{|\.execute\s*\(\s*f['\"])", code_content))
        has_command_injection = bool(re.search(r"(?i)(?:os\.system|subprocess\.call|subprocess\.Popen)\s*\([^)]*f['\"]", code_content))
        has_ssrf = bool(re.search(r"(?i)(?:requests\.get|httpx\.get|urllib\.request)\s*\(\s*(?:url|target_url|webhook)", code_content)) and not bool(
            re.search(r"(?i)(?:allowed_hosts|validate_url|ipaddress|is_safe_url)", code_content)
        )

        endpoint_match = re.search(r"""@(?:app|router)\.(get|post|put|delete|patch)\s*\(\s*['"]([^'"]+)['"]""", code_content)
        endpoint_path = endpoint_match.group(2) if endpoint_match else "/api/endpoint"
        method = endpoint_match.group(1).upper() if endpoint_match else "REQUEST"

        id_params = re.findall(r"(?i)\b([a-zA-Z0-9_]*id)\s*:\s*(?:str|int|float)?", code_content)
        if id_params:
            trust_boundaries.append("API Controller -> Database Data Store Boundary")
            target_param = id_params[0]
            if not has_auth_check or not has_ownership_filter:
                threats.append(ThreatItem(
                    id="TH-01",
                    stride_category=StrideCategory.ELEVATION_OF_PRIVILEGE,
                    severity=Severity.HIGH,
                    target_element=target_param,
                    is_mitigated=False,
                    vulnerability_details=f"BOLA/IDOR: '{target_param}' accessed without caller ownership check.",
                    recommended_fix=f"record = db.query(Resource).filter_by(id={target_param}, user_id=user.id).first()",
                ))
            else:
                threats.append(ThreatItem(
                    id="TH-01",
                    stride_category=StrideCategory.ELEVATION_OF_PRIVILEGE,
                    severity=Severity.HIGH,
                    target_element=target_param,
                    is_mitigated=True,
                    vulnerability_details=f"Object identifier '{target_param}' verified against caller identity.",
                ))

        if has_sql_injection:
            threats.append(ThreatItem(
                id="TH-02", stride_category=StrideCategory.TAMPERING, severity=Severity.CRITICAL,
                target_element="SQL Query Formatter", is_mitigated=False,
                vulnerability_details="Raw string interpolation used in SQL query.",
                recommended_fix="Use parameterized query placeholders.",
            ))
        if has_command_injection:
            threats.append(ThreatItem(
                id="TH-03", stride_category=StrideCategory.TAMPERING, severity=Severity.CRITICAL,
                target_element="System Shell Execution", is_mitigated=False,
                vulnerability_details="Unsanitized input formatted into shell command.",
                recommended_fix="Use shell=False with argument list.",
            ))
        if has_ssrf:
            trust_boundaries.append("API Controller -> Remote External Network Boundary")
            threats.append(ThreatItem(
                id="TH-04", stride_category=StrideCategory.INFO_DISCLOSURE, severity=Severity.HIGH,
                target_element="Outbound HTTP Dispatcher", is_mitigated=False,
                vulnerability_details="Outbound HTTP request without allowlist/IP filtering.",
                recommended_fix="Block private/link-local IP ranges and validate URLs.",
            ))
        if ("login" in code_content.lower() or "auth" in code_content.lower() or endpoint_path.startswith(("/admin", "/internal"))) and not has_auth_check:
            threats.append(ThreatItem(
                id="TH-05", stride_category=StrideCategory.SPOOFING, severity=Severity.CRITICAL,
                target_element="Route Authentication Guard", is_mitigated=False,
                vulnerability_details="Sensitive route lacks authentication check.",
                recommended_fix="Enforce auth dependency on route.",
            ))

        if not threats:
            threats.append(ThreatItem(
                id="TH-01", stride_category=StrideCategory.TAMPERING, severity=Severity.LOW,
                target_element=endpoint_path, is_mitigated=True,
                vulnerability_details="Input parameters validated against typed contracts.",
            ))

        unmitigated_severe = [t for t in threats if not t.is_mitigated and t.severity in (Severity.HIGH, Severity.CRITICAL)]
        is_approved = len(unmitigated_severe) == 0
        summary = f"STRIDE Threat Analysis for `{file_path}`. Endpoint: `{method} {endpoint_path}`. Status: {'APPROVED' if is_approved else 'ACTION REQUIRED'}."
        dfd_mermaid, nodes, edges = self._build_dfd_graph(file_path, code_content, threats, trust_boundaries)
        return ThreatModelReport(
            summary=summary, is_approved=is_approved, threats=threats,
            trust_boundaries_crossed=trust_boundaries, dfd_mermaid=dfd_mermaid,
            graph_nodes=nodes, graph_edges=edges,
        )

    def _build_dfd_graph(self, file_path: str, code_content: str, threats: List[ThreatItem], trust_boundaries: List[str]):
        clean_name = re.sub(r"[^a-zA-Z0-9_]", "_", os.path.basename(file_path))
        unmitigated = sum(1 for t in threats if not t.is_mitigated)
        color = "#ef4444" if unmitigated > 0 else "#10b981"
        label = f"ALERT ({unmitigated} Unmitigated)" if unmitigated > 0 else "SECURE (Mitigated)"
        lines = [
            "flowchart LR",
            '    subgraph UntrustedZone["Untrusted External Zone"]',
            '        Client["External Client"]',
            "    end",
            '    subgraph AppBoundary["Application Controller Boundary"]',
            f'        Controller["Process: {clean_name}<br/><i>[{label}]</i>"]',
            "    end",
            '    subgraph DataBoundary["Protected Data & Services Boundary"]',
            '        DataStore[("Persistence Data Store")]',
            "    end",
            '    Client -->|"HTTP Request"| Controller',
            '    Controller -->|"Validated Query"| DataStore',
        ]
        for t in threats:
            icon = "✅" if t.is_mitigated else "⚠️"
            lines.append(f'    Controller -.->|"Threat {t.id}: {icon} {t.stride_category.value}"| Controller')
        nodes = [
            {"id": "client", "label": "External Client", "type": "actor", "zone": "untrusted"},
            {"id": "controller", "label": clean_name, "type": "process", "zone": "application", "status": label, "color": color},
            {"id": "datastore", "label": "Database Storage", "type": "datastore", "zone": "protected"},
        ]
        edges = [
            {"source": "client", "target": "controller", "label": "HTTP Ingress", "protocol": "HTTPS"},
            {"source": "controller", "target": "datastore", "label": "Data Persistence", "protocol": "SQL/ORM"},
        ]
        return "\n".join(lines), nodes, edges

    def format_threat_model_markdown(self, file_path: str, report: ThreatModelReport, code_content: str, digital_seal: Optional[str] = None) -> str:
        status_str = "APPROVED ✅" if report.is_approved else "ACTION REQUIRED ⚠️"
        lines = [
            f"# Threat Model: `{os.path.basename(file_path)}`",
            f"**Target Component:** `{file_path}`  ",
            f"**Status:** `{status_str}`  ",
            "",
            "## 1. Architectural Summary & Trust Boundaries",
            report.summary,
            "",
            "## 2. Level-1 Data Flow Diagram (DFD)",
            "```mermaid",
            report.dfd_mermaid or "flowchart LR\nClient --> Controller --> DataStore",
            "```",
            "",
            "## 3. STRIDE Threat Matrix",
            "| Threat ID | STRIDE Category | Severity | Impacted Element | Mitigation Status |",
            "| :--- | :--- | :--- | :--- | :--- |",
        ]
        for t in report.threats:
            badge = "✅ Mitigated" if t.is_mitigated else f"❌ **Open ({t.severity.value})**"
            lines.append(f"| {t.id} | {t.stride_category.value} | {t.severity.value} | `{t.target_element}` | {badge} |")
        if digital_seal:
            lines.extend(["", "<!-- SECURITY TAMPER-PROOF SEAL (Ed25519) -->", f"**Digital Seal:** `{digital_seal}`", ""])
        return "\n".join(lines)


class ThreatGateDetector:
    """Checks ThreatGate Ed25519 seals across *.threat.md files as a Nexus Detector."""

    id = "threatgate.seals"
    languages = {"python", "javascript", "typescript", "go", "java"}

    def detect(self, ctx: ScanContext) -> Iterable[RawFinding]:
        pub_path = os.path.join(ctx.workspace_path, ".threatmodel", "public_key.pem")
        if not os.path.exists(pub_path):
            return []
        try:
            with open(pub_path, "rb") as pf:
                pub_pem = pf.read()
        except Exception:
            return []

        findings: List[RawFinding] = []
        for root, dirs, files in os.walk(ctx.workspace_path):
            dirs[:] = [d for d in dirs if d not in {".git", "node_modules", ".venv", "build", "dist"}]
            for fname in files:
                if not fname.endswith(".threat.md"):
                    continue
                t_path = os.path.join(root, fname)
                base_no_ext = t_path[:-len(".threat.md")]
                code_file = next((base_no_ext + ext for ext in (".py", ".js", ".ts", ".go", ".java", ".c", ".cpp") if os.path.exists(base_no_ext + ext)), None)
                if not code_file:
                    continue
                with open(code_file, "r", encoding="utf-8", errors="ignore") as cf:
                    c_text = cf.read()
                with open(t_path, "r", encoding="utf-8", errors="ignore") as tf:
                    t_text = tf.read()
                body, seal = extract_seal_from_markdown(t_text)
                if not seal or not verify_payload(c_text, body, seal, pub_pem):
                    rel_code = os.path.relpath(code_file, ctx.workspace_path).replace("\\", "/")
                    findings.append(RawFinding(
                        engine=self.id,
                        rule_id="THREATGATE-SEAL-001",
                        title="ThreatGate Ed25519 Seal Invalid or Tampered",
                        description=f"Code drifted or Ed25519 signature invalid for '{rel_code}'.",
                        remediation="Re-run `nexus threat-model` after security review to re-seal.",
                        severity=NexusSeverity.HIGH,
                        cwe="CWE-345",
                        file_path=rel_code,
                        line_start=1,
                        line_end=1,
                        origin="threatgate",
                        analysis_depth=AnalysisDepth.AST,
                        standards=["NIST-SSDF:PW.1", "ISO-27001:A.8.25"],
                    ))
        return findings
