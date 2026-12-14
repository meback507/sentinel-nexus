"""Conversational Security Copilot routed via Nexus LLMGateway with deterministic fallback."""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from nexus_core.models import LLMPolicy, LLMRequest
from .gateway import DefaultLLMGateway


class SecurityCopilotEngine:
    """Project-scoped AppSec copilot preserving baseline intents plus LLMGateway integration."""

    @classmethod
    def get_suggested_prompts(cls, findings: Optional[List[Dict[str, Any]]] = None) -> List[str]:
        prompts = [
            "Summarize the security posture and critical risks of this project.",
            "Which dependencies have the largest blast radius and known CVEs?",
            "What is our compliance readiness score for SOC 2 and ISO 27001?",
            "How do I remediate the highest severity vulnerability found?",
        ]
        if findings:
            crit = next((f for f in findings if f.get("severity") == "CRITICAL"), None)
            if crit:
                prompts.insert(0, f"How do I fix '{crit.get('title')}' in {crit.get('file_path')}?")
            sca = next((f for f in findings if f.get("type") == "sca" and f.get("package_name")), None)
            if sca:
                prompts.append(f"What is the upgrade path for vulnerable package '{sca.get('package_name')}'?")
        return prompts[:4]

    @classmethod
    def chat(
        cls,
        *,
        message: str,
        project_id: Optional[str],
        project_name: str,
        project_risk_score: float,
        findings: List[Dict[str, Any]],
        llm_policy: LLMPolicy = LLMPolicy.NONE,
        gateway: Optional[DefaultLLMGateway] = None,
        dependency_summary: Optional[Dict[str, Any]] = None,
        compliance_summary: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        criticals = [f for f in findings if f.get("severity") == "CRITICAL"]
        highs = [f for f in findings if f.get("severity") == "HIGH"]
        scas = [f for f in findings if f.get("type") in ("sca", "cve")]
        sasts = [f for f in findings if f.get("type") == "sast"]

        if gateway and llm_policy != LLMPolicy.NONE:
            sev_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
            top_findings = sorted(
                findings,
                key=lambda x: sev_order.get(str(x.get("severity") or "MEDIUM").upper(), 5),
            )[:6]
            ctx_lines = [
                f"- [{f.get('severity', 'HIGH')}] {f.get('title', 'Finding')} ({f.get('cwe_id') or 'CWE'}) at "
                f"{f.get('file_path', '?')}:{f.get('line_start', 1)} | snippet={str(f.get('code_snippet') or '')[:140]}"
                for f in top_findings
            ]
            resp = gateway.complete(
                LLMRequest(
                    template_id="copilot",
                    system_prompt=(
                        "You are Sentinel Nexus AppSec Engineer. Answer concisely in JSON {\"reply\": \"...\"} "
                        "with actionable, step-by-step secure code remediation recommendations grounded in the provided findings."
                    ),
                    user_prompt=(
                        f"Project={project_name}, risk={project_risk_score}, total={len(findings)}, critical={len(criticals)}, "
                        f"high={len(highs)}.\nTop findings:\n" + "\n".join(ctx_lines) + f"\n\nUser Question: {message}"
                    ),
                    output_schema={"required": ["reply"]},
                    project_id=project_id,
                    llm_policy=llm_policy,
                    max_tokens=1024,
                )
            )
            if resp.success and resp.content_json:
                return {
                    "reply": resp.content_json["reply"],
                    "provider": resp.provider,
                    "model": resp.model,
                    "suggested_actions": [],
                    "citations": [],
                    "project_context": {
                        "project_id": project_id,
                        "project_name": project_name,
                        "findings_count": len(findings),
                        "critical_count": len(criticals),
                        "high_count": len(highs),
                    },
                }

        msg_lower = (message or "").lower().strip()
        actions: List[Dict[str, str]] = []
        citations: List[Dict[str, Any]] = []

        if any(w in msg_lower for w in ["summary", "overview", "posture", "status", "health", "score"]):
            grade = (
                "A (Low Risk)"
                if project_risk_score < 30
                else "B (Moderate Risk)"
                if project_risk_score < 60
                else "C (High Risk)"
                if project_risk_score < 80
                else "F (Critical Danger)"
            )
            reply = (
                f"### Security Posture Summary: **{project_name}**\n\n"
                f"* **Composite Risk Score:** `{project_risk_score}/100` — **{grade}**\n"
                f"* **Open Findings:** **{len(findings)}** (Critical: {len(criticals)}, High: {len(highs)})\n"
                f"* **Engines:** SAST={len(sasts)}, SCA={len(scas)}"
            )
            actions = [{"label": "Review Critical Findings", "action": "navigate_triage"}]
        elif any(w in msg_lower for w in ["how to fix", "fix", "remediat", "sql", "sqli", "injection", "xss"]):
            reply = (
                "### Remediation Architecture Guide\n\n"
                "- **SQLi (CWE-89):** Use parameterized queries instead of string interpolation.\n"
                "- **XSS (CWE-79):** Use `textContent` or safe framework escaping instead of `innerHTML`."
            )
            actions = [{"label": "Launch Fix Review", "action": "navigate_patch"}]
        elif any(w in msg_lower for w in ["dependenc", "sca", "cve", "blast radius", "supply chain", "package"]):
            dep_sum = (dependency_summary or {}).get("summary", {})
            reply = (
                f"### Supply Chain Analysis: **{project_name}**\n\n"
                f"* **Monitored Packages:** {dep_sum.get('total_dependencies', len(scas))}\n"
                f"* **Vulnerable Packages:** {dep_sum.get('vulnerable_count', len(scas))}"
            )
            actions = [{"label": "Open Supply Chain", "action": "navigate_deptree"}]
        elif any(w in msg_lower for w in ["compliance", "soc2", "soc 2", "pci", "iso", "hipaa", "nist", "audit"]):
            meta = (compliance_summary or {}).get("meta", {})
            reply = (
                f"### Compliance Readiness: **{project_name}**\n\n"
                f"* **Overall Readiness:** **{meta.get('overall_compliance_score', 100)}%** "
                f"({meta.get('compliance_readiness_status', 'READY')})"
            )
            actions = [{"label": "Compliance Matrix", "action": "navigate_compliance"}]
        else:
            reply = (
                f"Sentinel Copilot ready for **{project_name}** "
                f"({len(findings)} findings; {len(criticals)} critical, {len(highs)} high). "
                "Ask about posture summary, remediation steps, supply chain blast radius, or compliance."
            )
            actions = [{"label": "Project Posture", "action": "prompt_summary"}]

        return {
            "reply": reply,
            "suggested_actions": actions,
            "citations": citations,
            "project_context": {
                "project_id": project_id,
                "project_name": project_name,
                "findings_count": len(findings),
                "critical_count": len(criticals),
                "high_count": len(highs),
            },
        }
