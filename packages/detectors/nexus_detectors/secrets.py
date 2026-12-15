"""High-Entropy Secret & Credential Scanner implementing Detector Protocol."""

from __future__ import annotations

import math
import os
import re
import subprocess
from typing import Any, Dict, Iterable, List, Optional

from nexus_core.models import RawFinding, ScanContext


class SecretScanner:
    SECRET_PATTERNS = [
        {"id": "SEC-AWS-001", "type": "AWS Access Key ID", "regex": r"""\b((?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16})\b""", "cwe": "CWE-798", "severity": "CRITICAL", "min_entropy": 3.0, "standards": ["ISO-27001 (A.8.12 Data Leakage)", "CIS Software Supply Chain (1.1)", "OWASP Top 10 (A07:2021)"]},
        {"id": "SEC-AWS-002", "type": "AWS Secret Access Key", "regex": r"""(?i)aws(?:_secret)?(?:_access)?(?:_key)?\s*[:=]\s*['"]([a-zA-Z0-9\/+=]{40})['"]""", "cwe": "CWE-798", "severity": "CRITICAL", "min_entropy": 4.5, "standards": ["ISO-27001 (A.8.12 Data Leakage)", "CIS Software Supply Chain (1.1)", "NIST-SSDF (PW.4.1)"]},
        {"id": "SEC-GH-001", "type": "GitHub Personal Access Token", "regex": r"""\b(gh[pousr]_[A-Za-z0-9_]{36,255}|github_pat_[0-9a-zA-Z_]{82})\b""", "cwe": "CWE-798", "severity": "CRITICAL", "min_entropy": 3.5, "standards": ["ISO-27001 (A.8.12)", "CIS:GitHub:1.1", "OWASP Top 10 (A07:2021)"]},
        {"id": "SEC-GL-001", "type": "GitLab Personal Access Token", "regex": r"""\b(glpat-[0-9a-zA-Z_\-]{20,255})\b""", "cwe": "CWE-798", "severity": "CRITICAL", "min_entropy": 3.5, "standards": ["ISO-27001 (A.8.12)", "NIST-SSDF (PW.4.1)"]},
        {"id": "SEC-SLACK-001", "type": "Slack Webhook URL", "regex": r"""(https:\/\/hooks\.slack\.com\/services\/T[0-9A-Z]{8,12}\/B[0-9A-Z]{8,12}\/[0-9A-Za-z]{24})""", "cwe": "CWE-798", "severity": "HIGH", "min_entropy": 3.2, "standards": ["ISO-27001 (A.8.12)", "OWASP Top 10 (A07:2021)"]},
        {"id": "SEC-SLACK-002", "type": "Slack Bot or User Token", "regex": r"""\b(xox[baprs]-[0-9]{10,13}-[0-9]{10,13}[a-zA-Z0-9-]*)\b""", "cwe": "CWE-798", "severity": "HIGH", "min_entropy": 3.4, "standards": ["ISO-27001 (A.8.12)", "OWASP Top 10 (A07:2021)"]},
        {"id": "SEC-OPENAI-001", "type": "OpenAI API Key", "regex": r"""\b(sk-(?!ant-)(?:proj-)?[a-zA-Z0-9_\-]{32,128})\b""", "cwe": "CWE-798", "severity": "HIGH", "min_entropy": 3.8, "standards": ["ISO-27001 (A.8.12)", "OWASP Top 10 (A07:2021)"]},
        {"id": "SEC-ANTH-001", "type": "Anthropic API Key", "regex": r"""\b(sk-ant-[a-zA-Z0-9_\-]{32,128})\b""", "cwe": "CWE-798", "severity": "HIGH", "min_entropy": 3.8, "standards": ["ISO-27001 (A.8.12)", "OWASP Top 10 (A07:2021)"]},
        {"id": "SEC-HF-001", "type": "HuggingFace Access Token", "regex": r"""\b(hf_[a-zA-Z0-9]{34,64})\b""", "cwe": "CWE-798", "severity": "HIGH", "min_entropy": 3.5, "standards": ["ISO-27001 (A.8.12)", "OWASP Top 10 (A07:2021)"]},
        {"id": "SEC-GCP-001", "type": "Google Cloud / Maps API Key", "regex": r"""\b(AIza[0-9A-Za-z_\-]{35})\b""", "cwe": "CWE-798", "severity": "HIGH", "min_entropy": 3.5, "standards": ["ISO-27001 (A.8.12)", "NIST-SSDF (PW.4.1)"]},
        {"id": "SEC-STRIPE-001", "type": "Stripe Live API Key", "regex": r"""\b((?:sk|rk)_live_[0-9a-zA-Z]{24,99})\b""", "cwe": "CWE-798", "severity": "CRITICAL", "min_entropy": 3.8, "standards": ["PCI-DSS (Req-6.3)", "ISO-27001 (A.8.12)", "OWASP Top 10 (A07:2021)"]},
        {"id": "SEC-TWILIO-001", "type": "Twilio Credentials", "regex": r"""\b(AC[a-f0-9]{32}|SK[a-f0-9]{32})\b""", "cwe": "CWE-798", "severity": "HIGH", "min_entropy": 3.2, "standards": ["ISO-27001 (A.8.12)", "OWASP Top 10 (A07:2021)"]},
        {"id": "SEC-SG-001", "type": "SendGrid API Key", "regex": r"""\b(SG\.[a-zA-Z0-9_\-]{22}\.[a-zA-Z0-9_\-]{43,64})\b""", "cwe": "CWE-798", "severity": "HIGH", "min_entropy": 3.8, "standards": ["ISO-27001 (A.8.12)", "OWASP Top 10 (A07:2021)"]},
        {"id": "SEC-KEY-001", "type": "Private Cryptographic Key", "regex": r"""(-----BEGIN (?:[A-Z0-9_\-]+ )?PRIVATE KEY(?: BLOCK)?-----)""", "cwe": "CWE-798", "severity": "CRITICAL", "min_entropy": 0.0, "standards": ["ISO-27001 (A.8.12)", "PCI-DSS (Req-3.5)", "NIST-SSDF (PW.4.1)"]},
        {"id": "SEC-DB-001", "type": "Database Connection String with Password", "regex": r"""\b((?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp)://[a-zA-Z0-9_\-\.]+:[^@\s]+@[a-zA-Z0-9.\-]+(?::[0-9]+)?/[a-zA-Z0-9_\.\-]*)""", "cwe": "CWE-798", "severity": "CRITICAL", "min_entropy": 3.0, "standards": ["ISO-27001 (A.8.12)", "PCI-DSS (Req-8.2)", "OWASP Top 10 (A07:2021)"]},
        {"id": "SEC-JWT-001", "type": "JSON Web Token (JWT)", "regex": r"""\b(ey[A-Za-z0-9-_=]+\.[A-Za-z0-9-_=]+\.[A-Za-z0-9-_.+/=]*)\b""", "cwe": "CWE-798", "severity": "HIGH", "min_entropy": 4.2, "standards": ["ISO-27001 (A.8.12)", "OWASP Top 10 (A07:2021)"]},
        {"id": "SEC-GEN-001", "type": "Generic High-Entropy Secret Assignment", "regex": r"""(?i)(?:api_key|access_token|client_secret|db_password|auth_token|secret_key|private_token)\s*[:=]\s*['"]([a-zA-Z0-9_\-\.!@#$%^&*]{16,})['"]""", "cwe": "CWE-798", "severity": "HIGH", "min_entropy": 3.6, "standards": ["ISO-27001 (A.8.12)", "OWASP Top 10 (A07:2021)"]},
    ]
    DUMMY_SUBSTRINGS = {"your_key", "your_api_key", "api_key_here", "insert_token_here", "dummy_secret", "dummy_token", "example_key", "changeme", "placeholder", "fake_secret", "sk_live_test"}
    SUPPRESSION_TAGS = {"sentinel-ignore", "sentinel-ignore secret", "pragma: allowlist secret", "gitleaks:allow", "nosecret"}

    @classmethod
    def calculate_shannon_entropy(cls, data: str) -> float:
        if not data:
            return 0.0
        freq: Dict[str, int] = {}
        for ch in data:
            freq[ch] = freq.get(ch, 0) + 1
        length = len(data)
        return round(-sum((c / length) * math.log2(c / length) for c in freq.values()), 2)

    @classmethod
    def is_dummy_value(cls, secret_val: str) -> bool:
        val_lower = secret_val.lower()
        if any(d in val_lower for d in cls.DUMMY_SUBSTRINGS):
            return True
        if len(set(secret_val)) <= 2 and len(secret_val) > 6:
            return True
        return False

    @classmethod
    def mask_secret(cls, secret_val: str) -> str:
        if not secret_val or len(secret_val) <= 8:
            return "********"
        return f"{secret_val[:4]}****...****{secret_val[-4:]}"

    @classmethod
    def scan_text(cls, content: str, file_path: str = "source.py", patterns: Optional[List[Dict[str, Any]]] = None) -> List[Dict[str, Any]]:
        findings: List[Dict[str, Any]] = []
        lines = content.splitlines()
        for pattern in (patterns if patterns is not None else cls.SECRET_PATTERNS):
            regex = re.compile(pattern["regex"])
            for line_idx, line in enumerate(lines, start=1):
                if any(tag in line.lower() for tag in cls.SUPPRESSION_TAGS):
                    continue
                for match in regex.finditer(line):
                    secret_val = match.group(1) if match.lastindex else match.group(0)
                    if not secret_val or cls.is_dummy_value(secret_val):
                        continue
                    entropy = cls.calculate_shannon_entropy(secret_val)
                    if entropy >= pattern.get("min_entropy", 3.0):
                        masked = cls.mask_secret(secret_val)
                        is_crit = pattern["severity"] == "CRITICAL"
                        ext = os.path.splitext(file_path)[1].replace(".", "") or "text"
                        safe_snippet = line.strip()[:160].replace(secret_val, masked)
                        findings.append({
                            "rule_id": pattern["id"],
                            "type": "secret",
                            "secret_type": pattern["type"],
                            "title": f"Exposed {pattern['type']}",
                            "description": f"High-entropy {pattern['type']} in {file_path}:{line_idx} (entropy={entropy:.2f}).",
                            "remediation": "Revoke the exposed token immediately and inject via environment or KMS/Vault.",
                            "severity": pattern["severity"],
                            "cwe_id": pattern["cwe"],
                            "cve_id": None,
                            "language": ext,
                            "file_path": file_path,
                            "line_start": line_idx,
                            "line_end": line_idx,
                            "code_snippet": safe_snippet,
                            "entropy": entropy,
                            "masked_value": masked,
                            "cvss_score": 8.9 if is_crit else 7.2,
                            "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N" if is_crit else "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:L/A:N",
                            "epss_score": 0.42 if is_crit else 0.18,
                            "epss_percentile": 0.94 if is_crit else 0.82,
                            "composite_risk_score": 88.0 if is_crit else 70.0,
                            "quadrant": "ACT_NOW" if is_crit else "CRITICAL_PATCH",
                            "urgency": "IMMEDIATE" if is_crit else "HIGH",
                            "sla_days": 2 if is_crit else 14,
                            "standards": pattern.get("standards", ["ISO-27001 (A.8.12)"]),
                            "status": "open",
                        })
        return findings

    scan_content = scan_text

    def scan_directory(self, target_dir: str, max_files: int = 1500) -> List[Dict[str, Any]]:
        findings: List[Dict[str, Any]] = []
        if not target_dir or not os.path.isdir(target_dir):
            return findings
        active_patterns = list(self.SECRET_PATTERNS)
        try:
            from nexus_rules.manager import rule_manager
            for r in rule_manager.load_project_rules(target_dir):
                if r.get("type", "").lower() in ("secret", "secrets", "token", "credentials"):
                    if not any(p.get("id") == r.get("id") for p in active_patterns):
                        active_patterns.append({
                            "id": r.get("id"), "type": r.get("name", "Custom Secret"), "regex": r.get("regex", ""),
                            "cwe": r.get("cwe", "CWE-798"), "severity": r.get("severity", "CRITICAL"),
                            "min_entropy": float(r.get("min_entropy", 2.0)), "standards": r.get("standards", ["ISO-27001 (A.8.12)"]),
                        })
        except Exception:
            pass

        skip = {".git", "node_modules", "vendor", "dist", "build", ".venv", "venv", "__pycache__", ".idea", ".vscode", "coverage", ".pytest_cache", "tests", "test", "__tests__", "testing", "fixtures", "spec", "mocks", "mock"}
        exts = {".py", ".js", ".ts", ".jsx", ".tsx", ".java", ".go", ".c", ".cpp", ".h", ".hpp", ".cs", ".php", ".rb", ".json", ".yaml", ".yml", ".env", ".ini", ".conf", ".cfg", ".toml", ".xml", ".sh", ".bash", ".sql", ".properties", ".txt", ".md"}
        count = 0
        for root, dirs, files in os.walk(target_dir):
            dirs[:] = [d for d in dirs if d not in skip and not d.startswith(".")]
            for file in files:
                if count >= max_files:
                    break
                ext = os.path.splitext(file)[1].lower()
                if not (ext in exts or file.startswith(".env") or file in ("Dockerfile", "Makefile")):
                    continue
                full_path = os.path.join(root, file)
                try:
                    if os.path.getsize(full_path) > 3 * 1024 * 1024:
                        continue
                    rel_path = os.path.relpath(full_path, target_dir)
                    norm_path = rel_path.replace("\\", "/").lower()
                    if any(p in skip for p in norm_path.split("/")) or any(norm_path.endswith(s) for s in ("_test.py", "_test.js", "_test.ts", "_test.go", "test.py")):
                        continue
                    with open(full_path, "r", encoding="utf-8", errors="ignore") as f:
                        findings.extend(self.scan_text(f.read(), file_path=rel_path, patterns=active_patterns))
                    count += 1
                except Exception:
                    continue
        return findings

    @classmethod
    def scan_git_history(
        cls,
        target_dir: str,
        *,
        max_commits: int = 25,
        patterns: Optional[List[Dict[str, Any]]] = None,
    ) -> List[Dict[str, Any]]:
        """Scan historical Git commits (`git log -p`) for previously committed/deleted secrets."""
        if not target_dir or not os.path.isdir(os.path.join(target_dir, ".git")):
            return []
        try:
            proc = subprocess.run(
                ["git", "-C", target_dir, "log", f"-n{max(1, max_commits)}", "-p", "--no-color"],
                capture_output=True,
                text=True,
                timeout=15,
            )
            if proc.returncode != 0 or not proc.stdout:
                return []
        except Exception:
            return []

        hist_findings: List[Dict[str, Any]] = []
        seen_masked: set[tuple[str, str]] = set()
        cur_sha = "HISTORY"
        cur_file = "unknown"
        for raw_ln in proc.stdout.splitlines():
            if raw_ln.startswith("commit "):
                cur_sha = raw_ln.split(" ", 1)[1].strip()[:10]
            elif raw_ln.startswith("+++ b/"):
                cur_file = raw_ln[6:].strip()
            elif raw_ln.startswith("+") and not raw_ln.startswith("+++"):
                added_line = raw_ln[1:]
                for hit in cls.scan_text(added_line, file_path=cur_file, patterns=patterns):
                    sig = (cur_file, str(hit.get("masked_value") or ""))
                    if sig in seen_masked:
                        continue
                    seen_masked.add(sig)
                    hit["rule_id"] = f"{hit['rule_id']}-HISTORY"
                    hit["title"] = f"{hit['title']} (Git Commit History)"
                    hit["description"] = (
                        f"Credential committed in git revision `{cur_sha}` inside `{cur_file}`. "
                        "Deleting in a later commit does not remove exposure — rotate/revoke immediately."
                    )
                    hit["history_commit"] = cur_sha
                    hist_findings.append(hit)
        return hist_findings


def calculate_shannon_entropy(val: str) -> float:
    return SecretScanner.calculate_shannon_entropy(val)


def mask_credential(val: str) -> str:
    return SecretScanner.mask_secret(val)


class SecretDetector:
    id = "secrets.entropy"
    languages = {"text", "python", "javascript", "typescript", "yaml", "json", "shell"}

    def detect(self, ctx: ScanContext) -> Iterable[RawFinding]:
        from nexus_detectors.registry import dict_to_raw_finding
        scanner = SecretScanner()
        head_items = scanner.scan_directory(ctx.workspace_path)
        seen_masked = {(i.get("file_path"), i.get("masked_value")) for i in head_items}
        for item in head_items:
            yield dict_to_raw_finding(item, engine=self.id, origin="secret")
        for h_item in scanner.scan_git_history(ctx.workspace_path):
            if (h_item.get("file_path"), h_item.get("masked_value")) not in seen_masked:
                yield dict_to_raw_finding(h_item, engine=self.id, origin="secret")
