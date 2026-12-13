"""Report Exporters: Executive HTML, OASIS SARIF v2.1.0, CycloneDX v1.5, OpenVEX v0.2.0, CSV, SonarQube."""

from __future__ import annotations

import csv
import datetime
import html as html_lib
import io
import json
import re
from typing import Any, Dict, List, Optional


class ReportGenerator:
    @classmethod
    def generate_html_report(cls, project: Dict[str, Any], scan: Dict[str, Any], findings: List[Dict[str, Any]]) -> str:
        total = len(findings)
        crit = sum(1 for f in findings if f.get("severity") == "CRITICAL")
        high = sum(1 for f in findings if f.get("severity") == "HIGH")

        standards_counts: Dict[str, int] = {}
        for f in findings:
            for s in f.get("standards", []):
                prefix = str(s).split(":")[0]
                standards_counts[prefix] = standards_counts.get(prefix, 0) + 1

        findings_rows = ""
        for f in findings:
            sev = str(f.get("severity", "LOW"))
            badge_cls = f"badge-{sev.lower()}"
            st_badges = "".join(f'<span class="std-badge">{html_lib.escape(str(s))}</span>' for s in f.get("standards", []))
            snip = f.get("code_snippet", "")
            snippet_html = f"<pre><code>{html_lib.escape(str(snip))}</code></pre>" if snip else ""
            author_str = html_lib.escape(f"{f.get('author_name', 'Unknown')} ({f.get('author_email', '')}) - Commit #{f.get('commit_hash', 'HEAD')}")
            quad = str(f.get("quadrant", "ROUTINE"))
            findings_rows += f"""
            <tr class="finding-row">
                <td><span class="badge {badge_cls}">{html_lib.escape(sev)}</span></td>
                <td>
                    <div class="finding-title">{html_lib.escape(str(f.get('title', '')))}</div>
                    <div class="finding-loc"><code>{html_lib.escape(str(f.get('file_path', '')))}:{f.get('line_start', 1)}</code> | {html_lib.escape(str(f.get('type', 'sast')).upper())}</div>
                    <div style="font-size: 12px; color: var(--primary); margin-bottom: 6px;"><strong>Authored by:</strong> {author_str}</div>
                    <div class="finding-desc">{html_lib.escape(str(f.get('description', '')))}</div>
                    {snippet_html}
                    <div class="remediation-box"><strong>Remediation:</strong> {html_lib.escape(str(f.get('remediation', '')))}</div>
                    <div class="std-container">{st_badges}</div>
                </td>
                <td>
                    <div class="metric-val"><strong>CVSS:</strong> {f.get('cvss_score', 0)}</div>
                    <div class="metric-val"><strong>EPSS:</strong> {f.get('epss_score', 0)} ({round(float(f.get('epss_percentile', 0))*100, 1)}%)</div>
                    <div class="metric-val"><strong>Risk Score:</strong> {f.get('composite_risk_score', 0)}/100</div>
                    <span class="quad-badge quad-{quad.lower()}">{html_lib.escape(quad)}</span>
                </td>
            </tr>
            """

        std_summary_html = "".join(
            f'<div class="std-card"><span class="std-num">{cnt}</span><span class="std-name">{html_lib.escape(std)}</span></div>'
            for std, cnt in sorted(standards_counts.items(), key=lambda x: x[1], reverse=True)
        )
        now_str = datetime.datetime.now(datetime.timezone.utc).strftime("%B %d, %Y - %H:%M UTC")
        proj_name = html_lib.escape(str(project.get("name", "Project")))
        return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="UTF-8"><title>Sentinel Nexus Executive Report - {proj_name}</title>
<style>
:root {{ --bg:#F2F5F4; --surface:#FFFFFF; --ink:#14201F; --muted:#5B6B69; --line:#D5DEDC; --primary:#1F5C5A; --critical:#C73A22; --high:#D4691A; --medium:#B88A10; --low:#4F7F73; }}
body {{ font-family: system-ui, sans-serif; background:var(--bg); color:var(--ink); margin:0; padding:32px; line-height:1.5; }}
.header {{ display:flex; justify-content:space-between; border-bottom:1px solid var(--line); padding-bottom:16px; margin-bottom:24px; }}
.kpi-grid {{ display:grid; grid-template-columns:repeat(4,1fr); gap:12px; margin-bottom:24px; }}
.kpi-card,.findings-table {{ background:var(--surface); border:1px solid var(--line); border-radius:10px; padding:16px; }}
.kpi-val {{ font-size:28px; font-weight:700; }}
.findings-table {{ width:100%; border-collapse:collapse; }}
.findings-table th,.findings-table td {{ padding:12px; border-bottom:1px solid var(--line); text-align:left; vertical-align:top; }}
.badge {{ padding:3px 8px; border-radius:6px; font-size:11px; font-weight:700; color:#fff; }}
.badge-critical {{ background:var(--critical); }} .badge-high {{ background:var(--high); }} .badge-medium {{ background:var(--medium); }} .badge-low {{ background:var(--low); }}
.std-summary {{ display:flex; flex-wrap:wrap; gap:8px; margin-bottom:20px; }}
.std-card {{ background:var(--surface); border:1px solid var(--line); border-radius:6px; padding:6px 10px; }}
.std-badge {{ background:#E8EFED; border:1px solid var(--line); border-radius:4px; padding:2px 6px; font-size:11px; margin-right:4px; }}
pre {{ background:#14201F; color:#E6EEEC; padding:10px; border-radius:6px; overflow:auto; }}
</style></head><body>
<div class="header"><div><h1>Sentinel Nexus Security Report</h1><div>{proj_name} ({html_lib.escape(str(project.get('git_branch','main')))})</div></div>
<div><div>Scan: {html_lib.escape(str(scan.get('id','N/A')))}</div><div>{now_str}</div></div></div>
<div class="kpi-grid">
<div class="kpi-card"><div class="kpi-val">{total}</div><div>Total Findings</div></div>
<div class="kpi-card"><div class="kpi-val" style="color:var(--critical)">{crit}</div><div>Critical</div></div>
<div class="kpi-card"><div class="kpi-val" style="color:var(--high)">{high}</div><div>High</div></div>
<div class="kpi-card"><div class="kpi-val" style="color:var(--primary)">{scan.get('composite_risk_score', 0)}/100</div><div>Risk Score</div></div>
</div>
<div class="std-summary">{std_summary_html}</div>
<table class="findings-table"><thead><tr><th>Severity</th><th>Finding & Remediation</th><th>Prioritization</th></tr></thead>
<tbody>{findings_rows or '<tr><td colspan="3">No vulnerabilities found.</td></tr>'}</tbody></table>
</body></html>"""

    @classmethod
    def generate_sarif(cls, project: Dict[str, Any], scan: Dict[str, Any], findings: List[Dict[str, Any]]) -> str:
        rules = []
        rule_ids_seen = set()
        results = []

        for f in findings:
            r_id = f.get("rule_id") or f.get("cwe_id") or f.get("cwe") or "NEXUS-GENERIC"
            if r_id not in rule_ids_seen:
                rule_ids_seen.add(r_id)
                rules.append(
                    {
                        "id": r_id,
                        "name": f.get("title", ""),
                        "shortDescription": {"text": f.get("title", "")},
                        "fullDescription": {"text": f.get("description", "")},
                        "help": {"text": f.get("remediation", "")},
                        "properties": {
                            "tags": f.get("standards", []),
                            "security-severity": str(f.get("cvss_score", 5.0)),
                        },
                    }
                )
            sev = str(f.get("severity", "MEDIUM")).upper()
            level = "error" if sev in ("CRITICAL", "HIGH") else "warning" if sev == "MEDIUM" else "note"
            results.append(
                {
                    "ruleId": r_id,
                    "level": level,
                    "message": {"text": f.get("description") or f.get("title", "")},
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": f.get("file_path", "")},
                                "region": {
                                    "startLine": max(1, int(f.get("line_start") or 1)),
                                    "endLine": max(1, int(f.get("line_end") or 1)),
                                },
                            }
                        }
                    ],
                }
            )

        sarif_doc = {
            "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "name": "Sentinel Nexus AppSec Engine",
                            "semanticVersion": "2.0.0",
                            "informationUri": "https://sentinel-nexus.local",
                            "rules": rules,
                        }
                    },
                    "results": results,
                }
            ],
        }
        return json.dumps(sarif_doc, indent=2)

    @classmethod
    def generate_cyclonedx_sbom(cls, project: Dict[str, Any], dependencies: List[Dict[str, Any]], findings: List[Dict[str, Any]]) -> str:
        components = [
            {
                "type": "library",
                "name": dep.get("name"),
                "version": dep.get("version"),
                "purl": f"pkg:{dep.get('ecosystem', 'generic')}/{dep.get('name')}@{dep.get('version')}",
                "licenses": [{"license": {"id": dep.get("license", "MIT")}}],
            }
            for dep in dependencies
        ]
        vulns = [
            {
                "id": f.get("cve_id") or f.get("cve"),
                "source": {"name": "NVD", "url": f"https://nvd.nist.gov/vuln/detail/{f.get('cve_id') or f.get('cve')}"},
                "ratings": [
                    {
                        "score": f.get("cvss_score"),
                        "severity": str(f.get("severity", "medium")).lower(),
                        "method": "CVSSv31",
                        "vector": f.get("cvss_vector"),
                    }
                ],
                "description": f.get("description"),
                "recommendation": f.get("remediation"),
            }
            for f in findings
            if (f.get("type") == "sca" or f.get("engine") == "sca") and (f.get("cve_id") or f.get("cve"))
        ]
        doc = {
            "bomFormat": "CycloneDX",
            "specVersion": "1.5",
            "serialNumber": f"urn:uuid:{project.get('id', 'nexus')}",
            "version": 1,
            "metadata": {
                "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(),
                "component": {"type": "application", "name": project.get("name", "project"), "version": "1.0.0"},
            },
            "components": components,
            "vulnerabilities": vulns,
        }
        return json.dumps(doc, indent=2)

    @classmethod
    def generate_csv(cls, findings: List[Dict[str, Any]]) -> str:
        output = io.StringIO()
        writer = csv.writer(output)
        writer.writerow([
            "ID", "Type", "Severity", "Title", "File Path", "Line Start", "Age (Days)", "First Seen",
            "Author Name", "Author Email", "Commit Hash", "CVSS", "EPSS", "Risk Score", "Quadrant",
            "CWE", "CVE", "Standards", "Status",
        ])
        for f in findings:
            writer.writerow([
                f.get("id"), f.get("type"), f.get("severity"), f.get("title"), f.get("file_path"),
                f.get("line_start"), f.get("age_days", 0),
                f.get("first_seen_date") or (str(f.get("first_seen", ""))[:10] if f.get("first_seen") else ""),
                f.get("author_name", "Unknown"), f.get("author_email", ""), f.get("commit_hash", "HEAD"),
                f.get("cvss_score"), f.get("epss_score"), f.get("composite_risk_score"), f.get("quadrant"),
                f.get("cwe_id") or f.get("cwe"), f.get("cve_id") or f.get("cve"),
                "; ".join(f.get("standards", [])), f.get("status"),
            ])
        return output.getvalue()

    @classmethod
    def generate_openvex(cls, project: Dict[str, Any], findings: List[Dict[str, Any]]) -> str:
        now = datetime.datetime.now(datetime.timezone.utc).isoformat()
        doc_id = f"https://sentinel-nexus.local/vex/{project.get('id', 'default')}/{int(datetime.datetime.now().timestamp())}"
        statements = []
        for f in findings:
            cve_or_id = f.get("cve_id") or f.get("cve") or f.get("cwe_id") or f.get("id")
            pkg_name = f.get("package_name") or project.get("name", "app")
            version = f.get("installed_version") or "1.0.0"
            subproduct_id = f"pkg:generic/{pkg_name}@{version}"
            status_curr = f.get("status", "open")
            reachability = f.get("reachability_status") or f.get("reachability") or ""

            if status_curr in ("resolved", "fixed"):
                status, justification, action_statement = "fixed", None, f"Remediated to {f.get('fixed_version', 'latest')}."
            elif status_curr == "false_positive" or reachability == "DORMANT":
                status = "not_affected"
                justification = "vulnerable_code_not_in_execute_path" if reachability == "DORMANT" else "inline_mitigations_already_exist"
                action_statement = None
            elif reachability == "REACHABLE" or f.get("cisa_kev") or f.get("in_kev"):
                status, justification, action_statement = "affected", None, f.get("remediation") or "Apply vendor patch."
            else:
                status, justification, action_statement = "under_investigation", None, "Triage evaluation in progress."

            stmt: Dict[str, Any] = {
                "vulnerability": {"name": cve_or_id, "description": f.get("title")},
                "timestamp": now,
                "products": [{"@id": subproduct_id, "identifiers": {"purl": subproduct_id}}],
                "status": status,
            }
            if justification:
                stmt["justification"] = justification
            if action_statement:
                stmt["action_statement"] = action_statement
            statements.append(stmt)

        return json.dumps({
            "@context": "https://openvex.dev/ns/v0.2.0",
            "@id": doc_id,
            "author": "Sentinel Nexus AppSec Platform",
            "timestamp": now,
            "version": 1,
            "tooling": "Sentinel-Nexus-v2.0",
            "statements": statements,
        }, indent=2)

    @classmethod
    def generate_spdx(cls, project: Dict[str, Any], findings: List[Dict[str, Any]]) -> str:
        from nexus_reports.sbom import sbom_generator

        dependencies = [
            {
                "name": f.get("package_name"),
                "version": f.get("installed_version") or "unknown",
                "ecosystem": f.get("language") or "pypi",
                "license": f.get("license") or "MIT",
            }
            for f in findings
            if f.get("package_name")
        ]
        doc = sbom_generator.generate_spdx(
            project_name=project.get("name", "Sentinel-Nexus"),
            components=dependencies or None,
            findings=findings,
        )
        return json.dumps(doc, indent=2)

    @classmethod
    def generate_sonarqube_generic_issues(cls, project: Dict[str, Any], scan: Optional[Dict[str, Any]], findings: List[Dict[str, Any]]) -> str:
        issues = []
        severity_map = {"CRITICAL": "BLOCKER", "HIGH": "CRITICAL", "MEDIUM": "MAJOR", "LOW": "MINOR"}
        effort_map = {"CRITICAL": 60, "HIGH": 30, "MEDIUM": 15, "LOW": 5}
        for f in findings:
            sev = str(f.get("severity", "MEDIUM")).upper()
            sonar_sev = f.get("sonar_severity") or severity_map.get(sev, "MAJOR")
            raw_type = f.get("sonar_type") or ("SECURITY_HOTSPOT" if "HOTSPOT" in str(f.get("sonar_type", "")).upper() else "VULNERABILITY")
            rule_id = f.get("sonar_key") or f.get("rule_id") or f.get("cwe_id") or "GENERIC-SAST"
            file_path = str(f.get("file_path", "")).lstrip("/\\")
            l_start = max(1, int(f.get("line_start") or 1))
            l_end = max(l_start, int(f.get("line_end") or l_start))
            issues.append({
                "engineId": "sentinel-nexus",
                "ruleId": rule_id,
                "severity": sonar_sev,
                "type": raw_type,
                "primaryLocation": {
                    "message": f.get("title") or f.get("description") or "Security vulnerability detected",
                    "filePath": file_path,
                    "textRange": {"startLine": l_start, "endLine": l_end},
                },
                "effortMinutes": effort_map.get(sev, 15),
            })
        return json.dumps({"issues": issues}, indent=2)

    @classmethod
    def generate_sonar_project_properties(cls, project: Dict[str, Any], scan: Optional[Dict[str, Any]] = None, findings: Optional[List[Dict[str, Any]]] = None) -> str:
        proj_name = project.get("name", "appsec-project")
        proj_key = re.sub(r"[^a-zA-Z0-9_\-\.:]", "_", proj_name.lower())
        branch = project.get("git_branch", "main")
        return (
            f"sonar.projectKey={proj_key}\n"
            f"sonar.projectName={proj_name}\n"
            "sonar.projectVersion=1.0.0\n"
            "sonar.sourceEncoding=UTF-8\n"
            "sonar.sources=.\n"
            "sonar.exclusions=**/.git/**,**/node_modules/**,**/.venv/**,**/dist/**,**/build/**,**/.sentinel/**,**/tests/**\n"
            "sonar.externalIssuesReportPaths=sonar-issues.json\n"
            "sonar.sarifReportPaths=sentinel-sarif.json\n"
            f"sonar.branch.name={branch}\n"
        )

    @classmethod
    def generate_github_actions_sonar_workflow(cls, project: Dict[str, Any]) -> str:
        proj_name = project.get("name", "appsec-project")
        proj_key = re.sub(r"[^a-zA-Z0-9_\-\.:]", "_", proj_name.lower())
        branch = project.get("git_branch", "main")
        return f"""name: "Sentinel Nexus SAST & SonarQube Code Security"

on:
  push:
    branches: [ "{branch}", "main", "develop" ]
  pull_request:
    branches: [ "{branch}", "main" ]

permissions:
  contents: read
  security-events: write

jobs:
  sast-and-sonar:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0
      - uses: actions/setup-python@v5
        with:
          python-version: "3.12"
      - run: pip install -r requirements.txt
      - run: python scripts/sentinel_cli.py scan . --fail-on HIGH --sonar-export sonar-issues.json
      - uses: SonarSource/sonarqube-scan-action@v2
        env:
          SONAR_TOKEN: ${{{{ secrets.SONAR_TOKEN }}}}
          SONAR_HOST_URL: ${{{{ secrets.SONAR_HOST_URL }}}}
        with:
          args: -Dsonar.projectKey={proj_key} -Dsonar.externalIssuesReportPaths=sonar-issues.json
"""

    @classmethod
    def generate_markdown(
        cls,
        findings: List[Dict[str, Any]],
        project_name: str = "nexus-project",
    ) -> str:
        """Render concise executive security summary in Markdown."""
        lines = [
            f"# Sentinel Nexus Security Report — {project_name}",
            "",
            f"- **Generated (UTC):** {datetime.datetime.now(datetime.timezone.utc).isoformat()}",
            f"- **Total Findings:** {len(findings)}",
            "",
            "| Severity | Type | File | Title | Risk Score |",
            "| :--- | :--- | :--- | :--- | ---: |",
        ]
        for f in findings[:200]:
            sev = str(f.get("severity") or "MEDIUM").upper()
            ftype = str(f.get("type") or "sast").upper()
            loc = f"{f.get('file_path', 'unknown')}:{f.get('line_start', 1)}"
            title = str(f.get("title") or "").replace("|", "/")[:80]
            risk = f.get("composite_risk_score", 0.0)
            lines.append(f"| {sev} | {ftype} | `{loc}` | {title} | {risk} |")
        return "\n".join(lines) + "\n"

    @classmethod
    def generate_pdf_bytes(
        cls,
        project: Dict[str, Any],
        scan: Dict[str, Any],
        findings: List[Dict[str, Any]],
    ) -> bytes:
        """Produce a valid minimal PDF 1.4 binary executive report without external binary dependencies."""
        proj_name = str(project.get("name") or "nexus-project")
        scan_id = str(scan.get("id") or "scan")[:16]
        text_lines = [
            f"Sentinel Nexus Security Report - {proj_name} ({scan_id})",
            f"Total Findings: {len(findings)} | Status: {scan.get('status', 'completed')}",
            "------------------------------------------------------------------------",
        ]
        for f in findings[:28]:
            sev = str(f.get("severity") or "MEDIUM")[:8]
            loc = f"{f.get('file_path', 'app')}:{f.get('line_start', 1)}"[:34]
            ttl = str(f.get("title") or "")[:44]
            text_lines.append(f"[{sev}] {loc} - {ttl}")

        def _pdf_esc(s: str) -> str:
            return s.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")

        stream_cmds = ["BT", "/F1 10 Tf", "40 760 Td", "14 TL"]
        for i, ln in enumerate(text_lines):
            cmd = f"({_pdf_esc(ln)}) Tj" if i == 0 else f"T* ({_pdf_esc(ln)}) Tj"
            stream_cmds.append(cmd)
        stream_cmds.append("ET")
        stream_data = "\n".join(stream_cmds).encode("latin-1", errors="replace")

        objects: list[bytes] = [
            b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n",
            b"2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n",
            b"3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>\nendobj\n",
            b"4 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n",
            f"5 0 obj\n<< /Length {len(stream_data)} >>\nstream\n".encode("ascii") + stream_data + b"\nendstream\nendobj\n",
        ]

        out = bytearray(b"%PDF-1.4\n")
        offsets: list[int] = [0]
        for obj in objects:
            offsets.append(len(out))
            out.extend(obj)
        xref_pos = len(out)
        out.extend(f"xref\n0 {len(offsets)}\n0000000000 65535 f \n".encode("ascii"))
        for off in offsets[1:]:
            out.extend(f"{off:010d} 00000 n \n".encode("ascii"))
        out.extend(
            f"trailer\n<< /Size {len(offsets)} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n".encode("ascii")
        )
        return bytes(out)
