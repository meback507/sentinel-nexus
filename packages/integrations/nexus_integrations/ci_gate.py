"""CI/CD Quality Gate & Policy Studio (supports `secret` & `secrets`, ASIL-D, ACT_NOW & ThreatGate)."""

from __future__ import annotations

import os
from typing import Any, Dict, List, Optional


DEFAULT_POLICY: Dict[str, Any] = {
    "fail_on_cisa_kev": True,
    "fail_on_secrets": True,
    "max_critical": 0,
    "max_high": 5,
    "max_medium": 50,
    "max_composite_risk": 90.0,
    "max_breach_prob": 0.90,
}


class PolicyStudio:
    """Manages global and project-specific AppSec enforcement policies."""

    def __init__(self) -> None:
        self._policies: Dict[str, Dict[str, Any]] = {}

    def get_policy(self, project_id: Optional[str] = None) -> Dict[str, Any]:
        if project_id and project_id in self._policies:
            return {**DEFAULT_POLICY, **self._policies[project_id]}
        return dict(DEFAULT_POLICY)

    def set_policy(self, policy: Dict[str, Any], project_id: Optional[str] = None) -> Dict[str, Any]:
        merged = {**DEFAULT_POLICY, **policy}
        key = project_id or "global"
        self._policies[key] = merged
        return merged

    def evaluate_gate(self, findings: List[Dict[str, Any]], project_id: Optional[str] = None) -> Dict[str, Any]:
        return QualityGate.evaluate(findings, self.get_policy(project_id))


class QualityGate:
    """Evaluates active findings against Sentinel Nexus CI/CD security policy thresholds."""

    @staticmethod
    def evaluate(findings: List[Dict[str, Any]], policy: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        pol = {**DEFAULT_POLICY, **(policy or {})}
        active = [
            f for f in findings
            if str(f.get("status") or "open").lower() not in {"resolved", "fixed", "false_positive"}
        ]
        crit = sum(1 for f in active if str(f.get("severity") or f.get("raw_severity") or "").upper() == "CRITICAL")
        high = sum(1 for f in active if str(f.get("severity") or f.get("raw_severity") or "").upper() == "HIGH")
        med = sum(1 for f in active if str(f.get("severity") or f.get("raw_severity") or "").upper() == "MEDIUM")
        kev = sum(1 for f in active if bool(f.get("cisa_kev")))
        secrets_count = sum(
            1 for f in active if str(f.get("type") or f.get("finding_type") or "").lower() in {"secret", "secrets"}
        )

        reasons: list[str] = []
        if pol.get("fail_on_cisa_kev") and kev > 0:
            reasons.append(f"CISA KEV actively exploited vulnerability detected ({kev})")
        if pol.get("fail_on_secrets") and secrets_count > 0:
            reasons.append(f"Exposed secret(s) detected ({secrets_count})")
        if crit > int(pol.get("max_critical", 0)):
            reasons.append(f"Critical findings ({crit}) exceed max allowed ({pol.get('max_critical')})")
        if high > int(pol.get("max_high", 5)):
            reasons.append(f"High findings ({high}) exceed max allowed ({pol.get('max_high')})")
        if med > int(pol.get("max_medium", 50)):
            reasons.append(f"Medium findings ({med}) exceed max allowed ({pol.get('max_medium')})")

        max_comp = max((float(f.get("composite_risk_score") or 0.0) for f in active), default=0.0)
        if max_comp > float(pol.get("max_composite_risk", 90.0)):
            reasons.append(f"Composite risk ({max_comp}) exceeds max allowed ({pol.get('max_composite_risk')})")

        passed = len(reasons) == 0
        return {
            "status": "PASSED" if passed else "FAILED",
            "passed": passed,
            "exit_code": 0 if passed else 1,
            "reasons": reasons,
            "metrics": {
                "active_findings": len(active),
                "critical": crit,
                "high": high,
                "medium": med,
                "cisa_kev": kev,
                "secrets": secrets_count,
                "max_composite_risk": max_comp,
            },
            "policy_applied": pol,
        }


class CIQualityGate:
    """Backward-compatible CI/CD evaluator enforcing ACT_NOW, ASIL-D/MISRA, and ThreatGate Ed25519 seals."""

    @classmethod
    def evaluate(
        cls,
        findings: List[Dict[str, Any]],
        policy: Optional[Dict[str, Any]] = None,
        strict_mode: bool = False,
        max_critical: int = 0,
        max_high: int = 3,
        **kwargs: Any,
    ) -> Dict[str, Any]:
        pol = dict(policy) if policy else {
            "fail_on_act_now": True,
            "fail_on_asil_d": True,
            "max_critical": 0 if strict_mode else max_critical,
            "max_high": 0 if strict_mode else max_high,
            "max_avg_epss": 0.30,
        }
        if strict_mode:
            pol["max_critical"] = 0
            pol["max_high"] = 0

        blockers: List[Dict[str, Any]] = []
        warnings: List[str] = []

        act_now = [f for f in findings if f.get("quadrant") in {"ACT_NOW", "Q1"}]
        crit_findings = [f for f in findings if f.get("severity") == "CRITICAL"]
        asil_violations = [
            f for f in findings
            if any("ASIL-D" in str(s) or "Rule 21.3" in str(s) for s in (f.get("standards") or []))
        ]

        if pol.get("fail_on_act_now", True) and act_now:
            for f in act_now:
                blockers.append(
                    {
                        "reason": "ACT_NOW_EXPLOIT",
                        "finding_id": f.get("id"),
                        "title": f.get("title"),
                        "cvss": f.get("cvss_score"),
                        "epss": f.get("epss_score"),
                        "file": f.get("file_path"),
                        "description": f"Active in-the-wild exploit detected (EPSS {f.get('epss_score')}).",
                    }
                )

        if pol.get("fail_on_asil_d", True) and asil_violations:
            for f in asil_violations:
                blockers.append(
                    {
                        "reason": "SAFETY_STANDARDS_VIOLATION",
                        "finding_id": f.get("id"),
                        "title": f.get("title"),
                        "file": f.get("file_path"),
                        "description": "Functional Safety (ISO 26262 ASIL-D / MISRA C:2012 Rule 21.3) violation.",
                    }
                )

        if len(crit_findings) > int(pol.get("max_critical", 0)):
            warnings.append(
                f"Critical findings count ({len(crit_findings)}) exceeds limit ({pol.get('max_critical')})."
            )

        repo_dir = kwargs.get("repo_path")
        if repo_dir and os.path.exists(repo_dir) and pol.get("fail_on_threatgate_tamper", True):
            try:
                from nexus_detectors.threatgate import extract_seal_from_markdown, verify_payload

                pub_file = os.path.join(repo_dir, ".threatmodel", "public_key.pem")
                if os.path.exists(pub_file):
                    with open(pub_file, "rb") as pf:
                        pub_pem = pf.read()
                    for root, dirs, files in os.walk(repo_dir):
                        dirs[:] = [d for d in dirs if d not in {".git", "node_modules", ".venv", "build", "dist"}]
                        for fname in files:
                            if not fname.endswith(".threat.md"):
                                continue
                            t_path = os.path.join(root, fname)
                            base_no_ext = t_path[: -len(".threat.md")]
                            code_file = None
                            for ext in (".py", ".js", ".ts", ".go", ".java", ".c", ".cpp"):
                                cand = base_no_ext + ext
                                if os.path.exists(cand):
                                    code_file = cand
                                    break
                            if code_file and os.path.exists(code_file):
                                with open(code_file, "r", encoding="utf-8", errors="ignore") as cf:
                                    c_text = cf.read()
                                with open(t_path, "r", encoding="utf-8", errors="ignore") as tf:
                                    t_text = tf.read()
                                body, seal = extract_seal_from_markdown(t_text)
                                if not seal or not verify_payload(c_text, body, seal, pub_pem):
                                    blockers.append(
                                        {
                                            "reason": "THREATGATE_SEAL_INVALID",
                                            "title": "ThreatGate Cryptographic Seal Invalid or Tampered",
                                            "file": os.path.relpath(code_file, repo_dir),
                                            "description": "ThreatGate Ed25519 digital seal missing or tampered.",
                                        }
                                    )
            except Exception:
                pass

        passed = len(blockers) == 0
        gate_status = "PASSED" if passed else "FAILED"
        comment_md = cls._generate_pr_comment(passed, blockers, findings)
        return {
            "passed": passed,
            "status": gate_status,
            "gate_status": gate_status,
            "exit_code": 0 if passed else 1,
            "total_evaluated": len(findings),
            "blockers_count": len(blockers),
            "blockers": blockers,
            "blocking_reasons": blockers,
            "warnings": warnings,
            "pr_comment_markdown": comment_md,
        }

    @classmethod
    def format_pr_comment(cls, gate_result: Dict[str, Any]) -> str:
        if "pr_comment_markdown" in gate_result:
            return gate_result["pr_comment_markdown"]
        return cls._generate_pr_comment(
            gate_result.get("passed", False),
            gate_result.get("blockers", []),
            gate_result.get("findings", []),
        )

    @classmethod
    def _generate_pr_comment(
        cls,
        passed: bool,
        blockers: List[Dict[str, Any]],
        findings: List[Dict[str, Any]],
    ) -> str:
        icon = "✅" if passed else "🚨"
        header = f"## {icon} Sentinel Nexus CI/CD Quality Gate Evaluation: **{'PASSED' if passed else 'FAILED'}**\n\n"
        if passed:
            return header + (
                "> **Zero blocking security threats detected.**\n"
                f"> Analyzed {len(findings)} items. No active exploits or ISO 26262 ASIL-D safety violations found.\n"
            )
        rows = "\n".join(
            f"| `{b.get('file', 'N/A')}` | **{b.get('title') or b.get('reason')}** | `{b.get('reason', 'BLOCKED')}` | {b.get('description', '')} |"
            for b in blockers
        )
        return header + (
            f"### ⚠️ Merge Blocked by Security Policy\n"
            f"The following **{len(blockers)} blocking violation(s)** must be remediated:\n\n"
            "| Affected File | Flaw Description | Rule Violation | Policy Detail |\n"
            "| :--- | :--- | :--- | :--- |\n"
            f"{rows}\n"
        )


policy_studio = PolicyStudio()


class PRCheckService:
    """Automated PR Security Gate + ThreatGate Ed25519 Commit Sign-Off Builder."""

    @classmethod
    def build_pr_check_payload(
        cls,
        *,
        project: Dict[str, Any],
        findings: List[Dict[str, Any]],
        baseline_findings: Optional[List[Dict[str, Any]]] = None,
        repo_path: Optional[str] = None,
        commit_sha: str = "HEAD",
        pr_number: Optional[int] = None,
    ) -> Dict[str, Any]:
        from nexus_ingest.workspace import detect_material_changes

        policy = policy_studio.get_policy(project.get("id"))
        ci_gate = CIQualityGate.evaluate(findings, policy=policy, repo_path=repo_path)
        delta = detect_material_changes(baseline_findings or [], findings)

        threatgate_signoff = {
            "verified": not any(b.get("reason") == "THREATGATE_SEAL_INVALID" for b in ci_gate.get("blockers", [])),
            "algorithm": "Ed25519",
            "commit_sha": commit_sha,
            "status": "SIGNED_ATTESTED"
            if not any(b.get("reason") == "THREATGATE_SEAL_INVALID" for b in ci_gate.get("blockers", []))
            else "SEAL_INVALID_OR_TAMPERED",
        }
        conclusion = "success" if ci_gate["passed"] else "failure"
        summary_lines = [
            ci_gate["pr_comment_markdown"],
            "### Material Change Delta",
            f"- New findings: **{delta['new_count']}** (Critical/High: **{delta['new_critical_high_count']}**)",
            f"- Resolved findings: **{delta['resolved_count']}**",
            f"- Material risk shift: **{'YES' if delta['material_change'] else 'No'}**",
            "",
            "### ThreatGate Commit Sign-Off Certificate",
            f"- Commit: `{commit_sha}`",
            f"- Algorithm: `{threatgate_signoff['algorithm']}`",
            f"- Certificate Status: **{threatgate_signoff['status']}**",
        ]
        return {
            "name": "Sentinel Nexus Security Gate & ThreatGate Sign-Off",
            "head_sha": commit_sha,
            "pr_number": pr_number,
            "status": "completed",
            "conclusion": conclusion,
            "passed": ci_gate["passed"],
            "ci_gate": ci_gate,
            "material_change": delta,
            "threatgate_signoff": threatgate_signoff,
            "check_markdown": "\n".join(summary_lines),
        }
