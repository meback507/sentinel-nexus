"""Baseline feature comparison matrix (explicitly labeled as reference comparison targets)."""

from typing import Any, Dict


class BenchmarkComparator:
    @classmethod
    def get_benchmark_report(cls) -> Dict[str, Any]:
        return {
            "note": "Vendor metrics are design targets/reference claims; see eval/ harness for reproducible measurements.",
            "tools": {
                "sentinel_nexus": {
                    "name": "Sentinel Nexus",
                    "category": "AI-Assisted AppSec + Variant Engine + ML FP Reduction + Incident Forecast",
                    "strengths": [
                        "3-Tier Variant Engine (Structural AST, Semantic Flow, Embedding) + Rule Induction",
                        "Two-stage FP Reducer (calibrated ML + slice-grounded LLM triage)",
                        "EPSS + KEV + Reachability + Incident Probability Forecast with honest basis badge",
                        "Verified auto-fix gate (re-scan + tests before PR)",
                        "ISO 26262 ASIL-D, MISRA C:2012, ISO 27001, NIST SSDF, ThreatGate Ed25519 seals",
                    ],
                },
                "semgrep": {"name": "Semgrep (OSS / Assistant)", "category": "AST Rule Engine"},
                "sonarqube": {"name": "SonarQube", "category": "Static Code Quality & SAST"},
                "depcheck": {"name": "OWASP Dependency-Check", "category": "SCA"},
            },
            "comparison_matrix": [
                {
                    "category": "Detection & Variant Matching",
                    "features": [
                        {
                            "feature": "3-Tier Variant Matching & Rule Induction",
                            "sentinel_nexus": {"supported": True, "value": "T1 Structural + T2 Flow + T3 Embeddings"},
                            "semgrep": {"supported": False, "value": "Manual YAML rules"},
                            "sonarqube": {"supported": False, "value": "Java plugin rules"},
                            "depcheck": {"supported": False, "value": "SCA only"},
                        },
                        {
                            "feature": "EPSS + KEV + Incident Forecast",
                            "sentinel_nexus": {"supported": True, "value": "Versioned EPSS + Prior/Learned Forecast"},
                            "semgrep": {"supported": False, "value": "None"},
                            "sonarqube": {"supported": False, "value": "None"},
                            "depcheck": {"supported": False, "value": "CVSS only"},
                        },
                    ],
                }
            ],
        }
