"""IaC & Container Security Engine implementing Detector Protocol."""

from __future__ import annotations

import os
import re
from typing import Any, Dict, Iterable, List, Optional

from nexus_core.models import RawFinding, ScanContext
from nexus_risk.scorer import risk_engine

IAC_RULES: List[Dict[str, Any]] = [
    {"id": "IAC-DOCKER-001", "name": "Container Process Running as Root User", "cwe": "CWE-250", "file_types": ["dockerfile"], "severity": "HIGH", "description": "Dockerfile does not specify a non-root USER instruction.", "remediation": "Add non-root user: RUN useradd -m appuser && USER appuser.", "standards": ["CIS:CIS-Docker-4.1", "NIST-800-53:AC-6", "ISO-27001:A.8.28"], "cvss": 7.8, "epss": 0.05},
    {"id": "IAC-DOCKER-002", "name": "Insecure Pipe to Shell (curl/wget | sh)", "cwe": "CWE-78", "file_types": ["dockerfile", "ci"], "regex": r"""(?i)(?:curl|wget)\s+[^\n\|]+\|\s*(?:ba)?sh""", "severity": "HIGH", "description": "Piping untrusted scripts directly to bash without checksum verification.", "remediation": "Verify SHA-256 checksum before executing.", "standards": ["OWASP:A03:2021", "NIST-SSDF:PW.8", "ISO-27001:A.8.25"], "cvss": 8.1, "epss": 0.18},
    {"id": "IAC-DOCKER-003", "name": "Unpinned or Mutable Base Image Tag (:latest)", "cwe": "CWE-1104", "file_types": ["dockerfile"], "regex": r"""(?i)^FROM\s+[a-zA-Z0-9_\-\.\/]+:(?:latest)\b|^FROM\s+[a-zA-Z0-9_\-\.\/]+(?:\s+AS\s+\w+)?$""", "severity": "MEDIUM", "description": "Base image uses mutable :latest or unpinned tag.", "remediation": "Pin base image with immutable SHA-256 digest.", "standards": ["CIS:CIS-Docker-4.3", "NIST-SSDF:PW.8", "ISO-27001:A.8.25"], "cvss": 5.3, "epss": 0.02},
    {"id": "IAC-DOCKER-004", "name": "Dangerous Daemon Port Exposed (SSH / Docker Socket)", "cwe": "CWE-200", "file_types": ["dockerfile", "compose"], "regex": r"""(?i)EXPOSE\s+.*(?:22|2375|2376)\b|ports:\s*.*\b(?:22:22|2375:2375)""", "severity": "HIGH", "description": "Exposing SSH or unauthenticated Docker daemon ports.", "remediation": "Remove SSH and daemon port bindings.", "standards": ["CIS:CIS-Docker-5.1", "ISO-27001:A.8.20"], "cvss": 7.5, "epss": 0.12},
    {"id": "IAC-DOCKER-005", "name": "Missing Container Healthcheck Definition", "cwe": "CWE-778", "file_types": ["dockerfile"], "severity": "LOW", "description": "Dockerfile lacks HEALTHCHECK instruction.", "remediation": "Add a HEALTHCHECK instruction.", "standards": ["CIS:CIS-Docker-4.6", "ISO-27001:A.8.28"], "cvss": 3.7, "epss": 0.01},
    {"id": "IAC-TF-001", "name": "S3 Bucket Public Read/Write Access Enabled", "cwe": "CWE-732", "file_types": ["terraform"], "regex": r"""(?i)acl\s*=\s*["'](?:public-read|public-read-write)["']""", "severity": "CRITICAL", "description": "S3 bucket configured with public ACL.", "remediation": "Set acl = private and enable aws_s3_bucket_public_access_block.", "standards": ["CIS:CIS-AWS-2.1.5", "ISO-27001:A.8.12", "NIST-800-53:AC-3"], "cvss": 9.1, "epss": 0.62},
    {"id": "IAC-TF-002", "name": "Overly Permissive IAM Wildcard Action (*)", "cwe": "CWE-269", "file_types": ["terraform"], "regex": r"""(?i)["']Action["']\s*:\s*(?:\[\s*["']\*["']\s*\]|["']\*["'])""", "severity": "HIGH", "description": "IAM Policy grants wildcard permissions.", "remediation": "Scope IAM actions to least privilege.", "standards": ["CIS:CIS-AWS-1.16", "NIST-800-53:AC-6", "ISO-27001:A.8.2"], "cvss": 8.2, "epss": 0.15},
    {"id": "IAC-TF-003", "name": "Unencrypted Cloud Storage or Database Volume", "cwe": "CWE-311", "file_types": ["terraform"], "regex": r"""(?i)(?:storage_encrypted|encrypted)\s*=\s*false""", "severity": "HIGH", "description": "Storage volume disables encryption at rest.", "remediation": "Set storage_encrypted = true.", "standards": ["ISO-27001:A.8.24", "PCI-DSS:Req-3.4", "NIST-800-53:SC-28"], "cvss": 7.4, "epss": 0.04},
    {"id": "IAC-K8S-001", "name": "Kubernetes Privileged Container Execution", "cwe": "CWE-250", "file_types": ["k8s"], "regex": r"""(?i)privileged\s*:\s*true""", "severity": "CRITICAL", "description": "Pod grants privileged host execution.", "remediation": "Remove privileged: true and drop capabilities.", "standards": ["CIS:CIS-K8s-5.2.1", "NIST-800-53:AC-6", "ISO-27001:A.8.28"], "cvss": 9.5, "epss": 0.45},
    {"id": "IAC-K8S-002", "name": "Pod Shares Host Process or Network Namespace", "cwe": "CWE-250", "file_types": ["k8s"], "regex": r"""(?i)(?:hostPID|hostNetwork|hostIPC)\s*:\s*true""", "severity": "HIGH", "description": "Pod shares host PID/Network/IPC namespace.", "remediation": "Set hostPID, hostNetwork, hostIPC to false.", "standards": ["CIS:CIS-K8s-5.2.2", "ISO-27001:A.8.20"], "cvss": 8.0, "epss": 0.11},
    {"id": "IAC-CI-001", "name": "Overly Permissive CI Workflow Permissions (write-all)", "cwe": "CWE-269", "file_types": ["ci"], "regex": r"""(?i)permissions\s*:\s*write-all""", "severity": "HIGH", "description": "GitHub Actions workflow grants write-all GITHUB_TOKEN scope.", "remediation": "Specify explicit minimal permissions.", "standards": ["CIS:CIS-GitHub-1.2", "NIST-SSDF:PW.8", "ISO-27001:A.8.25"], "cvss": 7.6, "epss": 0.08},
    {"id": "IAC-CI-002", "name": "Unpinned 3rd-Party GitHub Action Branch Tag", "cwe": "CWE-829", "file_types": ["ci"], "regex": r"""(?i)uses\s*:\s*[a-zA-Z0-9_\-\.\/]+@(?:main|master)\b""", "severity": "MEDIUM", "description": "Workflow pins action to mutable branch tag.", "remediation": "Pin actions to full commit SHA.", "standards": ["CIS:CIS-GitHub-1.3", "NIST-SSDF:PW.8", "ISO-27001:A.8.25"], "cvss": 6.1, "epss": 0.05},
]


class IaCEngine:
    def __init__(self, custom_rules: Optional[List[Dict[str, Any]]] = None):
        self.rules = list(IAC_RULES)
        if custom_rules:
            self.rules.extend(custom_rules)

    def scan_directory(self, target_dir: str) -> List[Dict[str, Any]]:
        try:
            from nexus_rules.manager import rule_manager
            for r in rule_manager.load_project_rules(target_dir):
                if r.get("type", "").lower() == "iac":
                    rc = dict(r)
                    rc.setdefault("file_types", rc.get("languages", ["dockerfile", "terraform", "k8s", "compose", "ci"]))
                    if not any(e.get("id") == rc.get("id") for e in self.rules):
                        self.rules.append(rc)
        except Exception:
            pass

        findings: List[Dict[str, Any]] = []
        if not os.path.exists(target_dir):
            return findings
        for root, dirs, files in os.walk(target_dir):
            dirs[:] = [d for d in dirs if d not in {".git", "node_modules", "vendor", ".venv", "__pycache__", "tests", "test", "__tests__", "testing", "fixtures"}]
            for fname in files:
                fpath = os.path.join(root, fname)
                rel_path = os.path.relpath(fpath, target_dir)
                ftype = self._classify_file(fname, rel_path)
                if not ftype:
                    continue
                try:
                    with open(fpath, "r", encoding="utf-8", errors="ignore") as f:
                        findings.extend(self.scan_content(f.read(), rel_path, ftype))
                except Exception:
                    continue
        return findings

    def scan_content(self, content: str, rel_path: str, file_type: Optional[str] = None) -> List[Dict[str, Any]]:
        if not file_type:
            file_type = self._classify_file(os.path.basename(rel_path), rel_path)
        if not file_type:
            return []
        lines = content.splitlines(keepends=True)
        findings: List[Dict[str, Any]] = []
        for rule in self.rules:
            if file_type not in rule.get("file_types", []):
                continue
            regex_pat = rule.get("regex")
            if regex_pat:
                for idx, line in enumerate(lines):
                    if re.search(regex_pat, line):
                        findings.append(self._build_finding(rule, rel_path, idx + 1, idx + 1, line.strip()))
            elif rule["id"] == "IAC-DOCKER-001":
                if lines and not any(re.match(r"(?i)^\s*USER\s+\S+", ln) for ln in lines):
                    findings.append(self._build_finding(rule, rel_path, 1, 1, lines[0].strip()))
            elif rule["id"] == "IAC-DOCKER-005":
                if lines and not any(re.match(r"(?i)^\s*HEALTHCHECK\b", ln) for ln in lines):
                    findings.append(self._build_finding(rule, rel_path, 1, 1, lines[0].strip()))
        return findings

    def _classify_file(self, fname: str, rel_path: str) -> str:
        low_name, low_path = fname.lower(), rel_path.lower().replace("\\", "/")
        if low_name == "dockerfile" or low_name.startswith("dockerfile.") or low_name == "containerfile":
            return "dockerfile"
        if "docker-compose" in low_name and low_name.endswith((".yml", ".yaml")):
            return "compose"
        if low_name.endswith((".tf", ".tfvars")):
            return "terraform"
        if ".github/workflows" in low_path and low_name.endswith((".yml", ".yaml")):
            return "ci"
        if low_name.endswith((".yaml", ".yml")) and any(k in low_path for k in ["k8s", "helm", "manifest", "deploy", "kubernetes"]):
            return "k8s"
        return ""

    def _build_finding(self, rule: Dict[str, Any], file_path: str, line_start: int, line_end: int, snippet: str) -> Dict[str, Any]:
        sev = rule.get("severity", "HIGH")
        cvss = float(rule.get("cvss", 7.0))
        epss = float(rule.get("epss", 0.05))
        standards = rule.get("standards", ["CIS:Docker:4.1"])
        prio = risk_engine.calculate_finding_priority(cvss_score=cvss, epss_score=epss, standards=standards)
        return {
            "rule_id": rule.get("id"), "type": "iac", "title": f"[{rule['id']}] {rule['name']}",
            "description": rule.get("description", "IaC misconfiguration."),
            "remediation": rule.get("remediation", "Harden configuration."),
            "severity": sev, "cwe_id": rule.get("cwe", "CWE-250"), "cve_id": None, "language": "iac",
            "file_path": file_path, "line_start": line_start, "line_end": line_end, "code_snippet": snippet[:200],
            "cvss_score": cvss,
            "cvss_vector": f"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:{'H' if sev in ['CRITICAL','HIGH'] else 'L'}/I:{'H' if sev in ['CRITICAL','HIGH'] else 'L'}/A:N",
            "epss_score": epss, "epss_percentile": 0.50, "composite_risk_score": prio["composite_risk_score"],
            "quadrant": prio["quadrant"], "urgency": prio["urgency"], "sla_days": prio["sla_days"],
            "standards": standards, "status": "open",
        }


class ContainerOSScanner:
    BASE_OS_CVE_DATABASE = [
        {"cve": "CVE-2023-38545", "package": "curl", "affected_versions": "< 8.4.0", "fixed_version": "8.4.0-r0", "severity": "CRITICAL", "cvss": 9.8, "distros": ["alpine", "debian", "ubuntu", "redhat"], "description": "SOCKS5 heap buffer overflow in curl."},
        {"cve": "CVE-2023-4911", "package": "glibc", "affected_versions": "< 2.35-0ubuntu3.4", "fixed_version": "2.35-0ubuntu3.4", "severity": "HIGH", "cvss": 7.8, "distros": ["ubuntu", "debian", "redhat"], "description": "Looney Tunables GLIBC buffer overflow."},
        {"cve": "CVE-2022-3602", "package": "openssl", "affected_versions": ">= 3.0.0, < 3.0.7", "fixed_version": "3.0.7", "severity": "HIGH", "cvss": 7.5, "distros": ["alpine", "debian", "ubuntu", "redhat"], "description": "OpenSSL X.509 buffer overrun."},
    ]

    @classmethod
    def scan_dockerfile_content(cls, content: str) -> Dict[str, Any]:
        iac_findings = IaCEngine().scan_content(content, "Dockerfile", "dockerfile")
        base_images: List[str] = []
        for line in content.splitlines():
            m = re.match(r"^FROM\s+([^\s]+)", line.strip(), re.I)
            if m:
                base_images.append(m.group(1))
        return {
            "simulated_os_cve_hints": True,
            "base_images": base_images,
            "total_findings": len(iac_findings),
            "findings": iac_findings,
            "os_cves": cls.BASE_OS_CVE_DATABASE if any("alpine" in b or "debian" in b or "ubuntu" in b for b in base_images) else [],
        }


class IaCDetector:
    id = "iac.policy"
    languages = {"dockerfile", "terraform", "yaml"}

    def detect(self, ctx: ScanContext) -> Iterable[RawFinding]:
        from nexus_detectors.registry import dict_to_raw_finding
        for item in IaCEngine().scan_directory(ctx.workspace_path):
            yield dict_to_raw_finding(item, engine=self.id, origin="iac")
