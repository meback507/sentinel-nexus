"""Regulatory & Compliance Framework Mapping Engine (SOC 2, PCI-DSS, ISO 27001, HIPAA, NIST CSF)."""

from __future__ import annotations

import datetime
import hashlib
import logging
from typing import Any, Dict, List, Optional

logger = logging.getLogger("nexus.reports.compliance")


class ComplianceFrameworkEngine:
    FRAMEWORKS = {
        "soc2": {
            "name": "SOC 2 Type II",
            "version": "2017 Trust Services Criteria",
            "controls": [
                {"id": "CC6.1", "title": "Logical Access Controls & Least Privilege", "description": "Restricts logical access to authorized users.", "vuln_triggers": ["auth", "token", "hardcoded_secret", "jwt", "privilege", "bola"], "weight": 25},
                {"id": "CC6.6", "title": "Boundary Protection & Infrastructure Defense", "description": "Protects perimeter against SSRF and injection.", "vuln_triggers": ["ssrf", "injection", "cors", "network", "firewall", "header"], "weight": 25},
                {"id": "CC6.7", "title": "Data Transmission Encryption & Integrity", "description": "Protects data in transit using modern TLS/crypto.", "vuln_triggers": ["tls", "ssl", "crypto", "deserialization", "md5", "sha1"], "weight": 25},
                {"id": "CC7.1", "title": "Continuous Vulnerability Detection & Mitigation", "description": "Discovers and patches software vulnerabilities.", "vuln_triggers": ["cve", "dependency", "outdated", "sast", "patch"], "weight": 25},
            ],
        },
        "pci_dss": {
            "name": "PCI-DSS",
            "version": "v4.0 (Payment Card Industry)",
            "controls": [
                {"id": "Req 6.2", "title": "Secure Software Engineering Lifecycle", "description": "Custom software is analyzed with SAST.", "vuln_triggers": ["sast", "code_smell", "injection", "sqli", "xss"], "weight": 25},
                {"id": "Req 6.3", "title": "Vulnerability Remediation & Timely Patching", "description": "Vulnerabilities are patched within SLA.", "vuln_triggers": ["cve", "dependency", "patch", "outdated", "critical"], "weight": 25},
                {"id": "Req 6.5", "title": "Mitigation of OWASP Top 10 Software Attacks", "description": "Apps hardened against injection & bypass.", "vuln_triggers": ["sqli", "xss", "csrf", "ssrf", "injection", "rce"], "weight": 25},
                {"id": "Req 3.4", "title": "Protection of Cardholder Data & Secrets", "description": "Secrets must never be committed in plaintext.", "vuln_triggers": ["secret", "token", "api_key", "password", "leak"], "weight": 25},
            ],
        },
        "iso_27001": {
            "name": "ISO/IEC 27001",
            "version": "2022 Annex A",
            "controls": [
                {"id": "A.8.8", "title": "Management of Technical Vulnerabilities", "description": "Technical vulnerabilities evaluated & remediated.", "vuln_triggers": ["cve", "vulnerability", "patch", "sast", "dependency"], "weight": 25},
                {"id": "A.8.20", "title": "Network Security & Interface Controls", "description": "API endpoints and gateways are secured.", "vuln_triggers": ["network", "ssrf", "cors", "api", "port", "header"], "weight": 25},
                {"id": "A.8.24", "title": "Use of Cryptography", "description": "Cryptographic keys and algorithms comply with standards.", "vuln_triggers": ["crypto", "des", "rc4", "md5", "secret", "encryption"], "weight": 25},
                {"id": "A.8.28", "title": "Secure Coding Principles", "description": "Secure coding enforced across CI/CD.", "vuln_triggers": ["code", "sast", "buffer_overflow", "taint", "injection"], "weight": 25},
            ],
        },
        "hipaa": {
            "name": "HIPAA Security Rule",
            "version": "45 CFR Part 164 Subpart C",
            "controls": [
                {"id": "§164.312(a)(1)", "title": "Access Control (ePHI Protection)", "description": "Restricts ePHI to authorized roles.", "vuln_triggers": ["auth", "role", "privilege", "bola", "bfla", "access"], "weight": 35},
                {"id": "§164.312(c)(1)", "title": "Integrity of Data & Systems", "description": "Protects ePHI from unauthorized alteration.", "vuln_triggers": ["tampering", "sqli", "deserialization", "integrity"], "weight": 35},
                {"id": "§164.312(e)(1)", "title": "Transmission Security", "description": "Guards transmitted ePHI.", "vuln_triggers": ["tls", "ssl", "plaintext", "http", "transmission"], "weight": 30},
            ],
        },
        "nist_csf": {
            "name": "NIST CSF",
            "version": "v2.0 (Cybersecurity Framework)",
            "controls": [
                {"id": "PR.DS-01", "title": "Data-at-Rest Protection", "description": "Confidentiality and integrity of data at rest.", "vuln_triggers": ["crypto", "database", "secret", "leak", "storage"], "weight": 33},
                {"id": "PR.PS-02", "title": "Software Integrity & Supply Chain Defense", "description": "Dependencies verified for integrity.", "vuln_triggers": ["dependency", "cve", "sbom", "supply_chain", "outdated"], "weight": 33},
                {"id": "DE.CM-01", "title": "Continuous Network & Application Monitoring", "description": "Applications monitored for security events.", "vuln_triggers": ["monitoring", "audit", "dast", "rasp", "logging"], "weight": 34},
            ],
        },
    }

    def __init__(self, db_instance: Any = None) -> None:
        self.db = db_instance

    def evaluate_compliance(self, project_id: Optional[str] = None, findings: Optional[List[Dict[str, Any]]] = None) -> Dict[str, Any]:
        if findings is None and self.db:
            try:
                findings = self.db.list_findings(project_id)
            except Exception as e:
                logger.warning("Failed to query findings for compliance: %s", e)
                findings = []
        findings = findings or []

        framework_results = {}
        overall_passed_controls = 0
        overall_total_controls = 0

        for fw_key, fw in self.FRAMEWORKS.items():
            evaluated_controls = []
            fw_score = 100.0
            for ctrl in fw["controls"]:
                overall_total_controls += 1
                triggers = ctrl["vuln_triggers"]
                matched_findings = []
                for f in findings:
                    blob = f"{f.get('category', '')} {f.get('title', '')} {f.get('description', '')}".lower()
                    if any(t in blob for t in triggers):
                        matched_findings.append({
                            "id": f.get("id"),
                            "title": f.get("title"),
                            "severity": f.get("severity", "MEDIUM"),
                            "file": f.get("file_path", "unknown"),
                        })
                critical_count = sum(1 for m in matched_findings if m["severity"] == "CRITICAL")
                high_count = sum(1 for m in matched_findings if m["severity"] == "HIGH")
                total_violations = len(matched_findings)
                if critical_count > 0 or high_count >= 2:
                    status, penalty = "NON_COMPLIANT", ctrl["weight"] * 1.0
                elif total_violations > 0:
                    status, penalty = "PARTIAL_COMPLIANCE", ctrl["weight"] * 0.4
                else:
                    status, penalty = "COMPLIANT", 0.0
                    overall_passed_controls += 1

                fw_score = max(0.0, fw_score - penalty)
                evaluated_controls.append({
                    "control_id": ctrl["id"],
                    "title": ctrl["title"],
                    "description": ctrl["description"],
                    "status": status,
                    "violations_count": total_violations,
                    "critical_violations": critical_count,
                    "sample_findings": matched_findings[:3],
                })

            grade = (
                "A (Audit Ready)"
                if fw_score >= 90
                else "B (Minor Gaps)"
                if fw_score >= 75
                else "C (Action Required)"
                if fw_score >= 50
                else "F (High Non-Compliance Risk)"
            )
            framework_results[fw_key] = {
                "name": fw["name"],
                "version": fw["version"],
                "compliance_score": round(fw_score, 1),
                "grade": grade,
                "controls": evaluated_controls,
            }

        avg_score = round(sum(f["compliance_score"] for f in framework_results.values()) / max(len(framework_results), 1), 1)
        return {
            "meta": {
                "overall_compliance_score": avg_score,
                "passed_controls": overall_passed_controls,
                "total_controls": overall_total_controls,
                "compliance_readiness_status": "AUDIT_READY" if avg_score >= 85 else "ACTION_REQUIRED" if avg_score >= 60 else "FAILING",
                "frameworks_count": len(framework_results),
            },
            "frameworks": framework_results,
        }

    def generate_executive_report_html(self, project_id: Optional[str] = None, findings: Optional[List[Dict[str, Any]]] = None) -> str:
        proj_name = "Enterprise Portfolio"
        if project_id and self.db:
            proj = self.db.get_project_by_id(project_id)
            if proj:
                proj_name = proj.get("name", project_id)
        eval_data = self.evaluate_compliance(project_id=project_id, findings=findings)
        meta = eval_data.get("meta", {})
        frameworks = eval_data.get("frameworks", {})
        now_str = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
        seal = hashlib.sha256(f"NEXUS-COMPLIANCE:{project_id}:{meta.get('overall_compliance_score')}:{now_str}".encode()).hexdigest()

        rows = "".join(
            f"<tr><td>{fw['name']}</td><td><code>{c['control_id']}</code></td><td>{c['title']}</td><td>{c['status']}</td><td>{c['violations_count']}</td></tr>"
            for fw in frameworks.values()
            for c in fw.get("controls", [])
        )
        return (
            f"<!DOCTYPE html><html><head><meta charset='UTF-8'><title>Compliance Crosswalk - {proj_name}</title></head>"
            f"<body><h1>Sentinel Nexus Executive Compliance Dossier: {proj_name}</h1>"
            f"<p>Overall: {meta.get('overall_compliance_score')}% ({meta.get('compliance_readiness_status')}) | Seal: {seal[:24]}</p>"
            f"<table border='1' cellspacing='0' cellpadding='6'><thead><tr><th>Framework</th><th>Control</th><th>Title</th><th>Status</th><th>Violations</th></tr></thead>"
            f"<tbody>{rows}</tbody></table></body></html>"
        )


class SLADigestReporter:
    """Computes scheduled SLA compliance, MTTR, and KEV exposure digests."""

    @staticmethod
    def generate_digest(store: Any, *, project_id: Optional[str] = None) -> Dict[str, Any]:
        findings = store.list_findings(project_id=project_id) if store else []
        now = datetime.datetime.now(datetime.timezone.utc)
        open_items: List[Dict[str, Any]] = []
        overdue_items: List[Dict[str, Any]] = []
        resolved_mttr_hours: List[float] = []
        by_severity: Dict[str, int] = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
        kev_open = 0

        for f in findings:
            st = str(f.get("status") or "open").lower()
            sev = str(f.get("severity") or "MEDIUM").upper()
            first_raw = str(f.get("first_seen") or "")
            first_dt: Optional[datetime.datetime] = None
            if first_raw:
                try:
                    first_dt = datetime.datetime.fromisoformat(first_raw.replace("Z", "+00:00"))
                    if first_dt.tzinfo is None:
                        first_dt = first_dt.replace(tzinfo=datetime.timezone.utc)
                except Exception:
                    first_dt = None

            if st in {"resolved", "fixed", "mitigated"}:
                last_raw = str(f.get("last_seen") or "")
                if first_dt and last_raw:
                    try:
                        end_dt = datetime.datetime.fromisoformat(last_raw.replace("Z", "+00:00"))
                        if end_dt.tzinfo is None:
                            end_dt = end_dt.replace(tzinfo=datetime.timezone.utc)
                        hrs = max(0.25, (end_dt - first_dt).total_seconds() / 3600.0)
                        resolved_mttr_hours.append(hrs)
                    except Exception:
                        pass
                continue

            if st in {"false_positive", "accepted_risk", "accepted"}:
                continue

            open_items.append(f)
            by_severity[sev] = by_severity.get(sev, 0) + 1
            if f.get("cisa_kev"):
                kev_open += 1
            sla_days = int(f.get("sla_days") or 30)
            age_days = ((now - first_dt).total_seconds() / 86400.0) if first_dt else 0.0
            if age_days > sla_days:
                overdue_items.append(
                    {
                        "id": f.get("id"),
                        "title": f.get("title"),
                        "severity": sev,
                        "age_days": round(age_days, 1),
                        "sla_days": sla_days,
                        "cisa_kev": bool(f.get("cisa_kev")),
                    }
                )

        total_open = len(open_items)
        within_sla = max(0, total_open - len(overdue_items))
        sla_pct = round((within_sla / total_open) * 100.0, 1) if total_open > 0 else 100.0
        avg_mttr = round(sum(resolved_mttr_hours) / len(resolved_mttr_hours), 1) if resolved_mttr_hours else 0.0

        markdown_summary = (
            f"### Sentinel Nexus SLA & MTTR Security Digest ({now.strftime('%Y-%m-%d')})\n"
            f"- **SLA Compliance:** {sla_pct}% ({within_sla}/{total_open} open within SLA)\n"
            f"- **Overdue Findings:** {len(overdue_items)} | **Open CISA KEV:** {kev_open}\n"
            f"- **Mean Time to Remediate (MTTR):** {avg_mttr}h\n"
            f"- **Open by Severity:** Critical={by_severity.get('CRITICAL', 0)}, High={by_severity.get('HIGH', 0)}, Medium={by_severity.get('MEDIUM', 0)}, Low={by_severity.get('LOW', 0)}"
        )
        return {
            "generated_at": now.isoformat(),
            "project_id": project_id,
            "total_findings": len(findings),
            "total_open": total_open,
            "overdue_sla_count": len(overdue_items),
            "kev_exposure_count": kev_open,
            "sla_compliance_pct": sla_pct,
            "avg_mttr_hours": avg_mttr,
            "by_severity": by_severity,
            "overdue_items": overdue_items[:20],
            "markdown_summary": markdown_summary,
        }
