"""CVSS v3.1 calculator, backward-compatible RiskEngine, and Spec Section 12.2 NexusRiskScorer."""

from __future__ import annotations

from typing import Any, Dict, Optional, Tuple

from nexus_core.models import (
    ActionQuadrant,
    Exposure,
    Finding,
    Reachability,
    RiskContext,
    RiskResult,
    Severity,
)
from .intel_sync import cisa_service, epss_service


class CVSSService:
    @staticmethod
    def get_severity(score: float) -> str:
        if score >= 9.0:
            return "CRITICAL"
        if score >= 7.0:
            return "HIGH"
        if score >= 4.0:
            return "MEDIUM"
        if score > 0.0:
            return "LOW"
        return "NONE"

    @staticmethod
    def calculate_v31(
        av: str = "N",
        ac: str = "L",
        pr: str = "N",
        ui: str = "N",
        s: str = "U",
        c: str = "H",
        i: str = "H",
        a: str = "H",
    ) -> Tuple[float, str]:
        av_w = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
        ac_w = {"L": 0.77, "H": 0.44}
        pr_u = {"N": 0.85, "L": 0.62, "H": 0.27}
        pr_c = {"N": 0.85, "L": 0.68, "H": 0.50}
        ui_w = {"N": 0.85, "R": 0.62}
        cia_w = {"N": 0.0, "L": 0.22, "H": 0.56}

        iss = 1.0 - ((1.0 - cia_w.get(c, 0.56)) * (1.0 - cia_w.get(i, 0.56)) * (1.0 - cia_w.get(a, 0.56)))
        if s == "U":
            impact = 6.42 * iss
            pr_val = pr_u.get(pr, 0.85)
        else:
            impact = 7.52 * (iss - 0.029) - 3.25 * ((iss - 0.02) ** 15)
            pr_val = pr_c.get(pr, 0.85)

        exploitability = 8.22 * av_w.get(av, 0.85) * ac_w.get(ac, 0.77) * pr_val * ui_w.get(ui, 0.85)
        if impact <= 0:
            score = 0.0
        else:
            raw = min(impact + exploitability, 10.0) if s == "U" else min(1.08 * (impact + exploitability), 10.0)
            score = round(raw, 1)

        vector = f"CVSS:3.1/AV:{av}/AC:{ac}/PR:{pr}/UI:{ui}/S:{s}/C:{c}/I:{i}/A:{a}"
        return (score, vector)

    @classmethod
    def estimate_from_cwe(cls, cwe_id: str, vuln_name: str) -> Tuple[float, str]:
        cwe = (cwe_id or "").upper()
        name = (vuln_name or "").lower()
        if "89" in cwe or "sqli" in name:
            return cls.calculate_v31(av="N", ac="L", pr="N", ui="N", s="U", c="H", i="H", a="H")
        if "78" in cwe or "command" in name or "rce" in name:
            return cls.calculate_v31(av="N", ac="L", pr="N", ui="N", s="C", c="H", i="H", a="H")
        if "798" in cwe or "secret" in name or "credential" in name:
            return cls.calculate_v31(av="N", ac="L", pr="N", ui="N", s="U", c="H", i="L", a="N")
        if "79" in cwe or "xss" in name:
            return cls.calculate_v31(av="N", ac="L", pr="N", ui="R", s="C", c="L", i="L", a="N")
        if "502" in cwe or "deserial" in name:
            return cls.calculate_v31(av="N", ac="L", pr="N", ui="N", s="U", c="H", i="H", a="H")
        if "119" in cwe or "buffer" in name or "misra" in name:
            return cls.calculate_v31(av="N", ac="H", pr="N", ui="N", s="U", c="H", i="H", a="H")
        if "22" in cwe or "traversal" in name:
            return cls.calculate_v31(av="N", ac="L", pr="N", ui="N", s="U", c="H", i="N", a="N")
        if "327" in cwe or "crypto" in name:
            return cls.calculate_v31(av="N", ac="H", pr="N", ui="N", s="U", c="H", i="N", a="N")
        return cls.calculate_v31(av="N", ac="L", pr="L", ui="N", s="U", c="L", i="L", a="N")


class NexusRiskScorer:
    """Implements `nexus_core.contracts.RiskScorer` per Section 12.2 formula."""

    _SEV_MAP = {
        Severity.CRITICAL: 0.95,
        Severity.HIGH: 0.78,
        Severity.MEDIUM: 0.55,
        Severity.LOW: 0.25,
        Severity.INFO: 0.10,
    }
    _REACH_MAP = {
        Reachability.REACHABLE: 1.0,
        Reachability.IMPORTED: 0.5,
        Reachability.DORMANT: 0.1,
        Reachability.UNKNOWN: 0.7,
    }
    _EXPOSURE_MAP = {
        Exposure.INTERNET: 1.0,
        Exposure.INTERNAL: 0.6,
        Exposure.OFFLINE: 0.3,
    }
    _SLA_DAYS = {
        ActionQuadrant.ACT_NOW: 2,
        ActionQuadrant.CRITICAL_PATCH: 14,
        ActionQuadrant.OPPORTUNISTIC: 30,
        ActionQuadrant.ROUTINE: 90,
    }

    def score(self, finding: Finding, ctx: RiskContext) -> RiskResult:
        cvss = ctx.cvss if ctx.cvss is not None else finding.cvss_score
        if cvss <= 0.0:
            est_cvss, _ = CVSSService.estimate_from_cwe(finding.cwe or "", finding.title)
            cvss = est_cvss

        is_cve = bool(finding.cve)
        in_kev = ctx.in_kev or finding.in_kev
        if not in_kev and finding.cve:
            kev_hit, _, _ = cisa_service.check_cisa_kev(finding.cve)
            in_kev = kev_hit

        epss = ctx.epss
        epss_ver = ctx.epss_model_version or finding.epss_model_version
        if epss is None:
            rec = epss_service.get_epss_record(finding.cve, finding.cwe or "", finding.title)
            epss = rec.epss
            epss_ver = rec.model_version

        severity_norm = min(max(cvss / 10.0, 0.0), 1.0) if (is_cve or cvss > 0) else self._SEV_MAP.get(finding.severity, 0.5)
        if is_cve:
            exploit_signal = max(epss, 1.0 if in_kev else 0.0, 0.8 if ctx.public_exploit else 0.0)
        else:
            exploit_signal = 1.0 if in_kev else (0.6 if ctx.variant_confirmed else 0.2)

        reach = self._REACH_MAP.get(ctx.reachability if ctx.reachability != Reachability.UNKNOWN else finding.reachability, 0.7)
        exposure = self._EXPOSURE_MAP.get(ctx.exposure, 0.6)
        impact = min(max(ctx.data_sensitivity / 5.0, 0.0), 1.0)

        risk = round(
            100.0 * (0.35 * severity_norm + 0.30 * exploit_signal + 0.15 * reach + 0.10 * exposure + 0.10 * impact),
            1,
        )
        risk = min(max(risk, 0.0), 100.0)

        if risk >= 75.0 or in_kev:
            quadrant = ActionQuadrant.ACT_NOW
            urgency = "IMMEDIATE"
        elif risk >= 55.0:
            quadrant = ActionQuadrant.CRITICAL_PATCH
            urgency = "HIGH"
        elif exploit_signal >= 0.5 and severity_norm < 0.7:
            quadrant = ActionQuadrant.OPPORTUNISTIC
            urgency = "ELEVATED"
        else:
            quadrant = ActionQuadrant.ROUTINE
            urgency = "LOW"

        return RiskResult(
            risk_score=risk,
            quadrant=quadrant,
            urgency=urgency,
            sla_days=self._SLA_DAYS[quadrant],
            cvss=cvss,
            epss=epss,
            epss_model_version=epss_ver,
            in_kev=in_kev,
            components={
                "severity_norm": round(severity_norm, 3),
                "exploit_signal": round(exploit_signal, 3),
                "reach": round(reach, 3),
                "exposure": round(exposure, 3),
                "impact": round(impact, 3),
            },
        )


class RiskEngine:
    """Backward-compatible risk engine preserving legacy tests and static helpers."""

    @staticmethod
    def calculate_composite_risk(
        cvss_score: float,
        epss_score: float,
        epss_percentile: float,
        is_production: bool = True,
        is_public_facing: bool = True,
        has_compliance_mandate: bool = True,
    ) -> Dict[str, Any]:
        impact_component = cvss_score * 5.0
        exploit_component = (epss_score * 35.0) + (epss_percentile * 5.0)
        env_component = 5.0 if (is_production and is_public_facing) else 2.0
        compliance_component = 5.0 if has_compliance_mandate else 1.0

        raw_score = impact_component + exploit_component + env_component + compliance_component
        score = min(max(round(raw_score, 1), 0.0), 100.0)

        high_cvss = cvss_score >= 7.0
        high_epss = epss_score >= 0.20 or epss_percentile >= 0.85

        if high_cvss and high_epss:
            quadrant, urgency, sla_days, color = "ACT_NOW", "IMMEDIATE", 2, "#ef4444"
            rec = "Active in-the-wild exploitation risk with severe impact. Hotfix or mitigate within 24-48 hours."
        elif high_cvss and not high_epss:
            quadrant, urgency, sla_days, color = "CRITICAL_PATCH", "HIGH", 14, "#f97316"
            rec = "Severe structural flaw with low current in-the-wild exploitation. Patch in next sprint cycle."
        elif not high_cvss and high_epss:
            quadrant, urgency, sla_days, color = "OPPORTUNISTIC", "ELEVATED", 30, "#eab308"
            rec = "Low impact flaw actively scanned by automated botnets. Deploy WAF rule or patch within 30 days."
        else:
            quadrant, urgency, sla_days, color = "ROUTINE", "LOW", 90, "#10b981"
            rec = "Low severity flaw with negligible threat activity. Track in backlog or routine maintenance."

        return {
            "composite_score": score,
            "composite_risk_score": score,
            "quadrant": quadrant,
            "urgency": urgency,
            "sla_days": sla_days,
            "badge_color": color,
            "recommendation": rec,
            "metrics": {
                "cvss_score": cvss_score,
                "epss_score": epss_score,
                "epss_percentile": epss_percentile,
            },
        }

    @classmethod
    def calculate_finding_priority(
        cls,
        cvss_score: float,
        epss_score: float = 0.05,
        epss_percentile: float = 0.50,
        standards: Any = None,
        is_production: bool = True,
        is_public_facing: bool = True,
        has_compliance_mandate: bool = True,
    ) -> Dict[str, Any]:
        return cls.calculate_composite_risk(
            cvss_score=cvss_score,
            epss_score=epss_score,
            epss_percentile=epss_percentile,
            is_production=is_production,
            is_public_facing=is_public_facing,
            has_compliance_mandate=has_compliance_mandate,
        )

    @classmethod
    def prioritize_finding(
        cls,
        cwe_id: str,
        vuln_name: str,
        cve_id: Optional[str] = None,
        provided_cvss: Optional[float] = None,
        provided_vector: Optional[str] = None,
        is_production: bool = True,
    ) -> Dict[str, Any]:
        if provided_cvss is not None and provided_cvss > 0:
            cvss_score = provided_cvss
            cvss_vector = provided_vector or "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
        else:
            cvss_score, cvss_vector = CVSSService.estimate_from_cwe(cwe_id, vuln_name)

        rec = epss_service.get_epss_record(cve_id, cwe_id, vuln_name)
        risk_data = cls.calculate_composite_risk(
            cvss_score=cvss_score,
            epss_score=rec.epss,
            epss_percentile=rec.percentile,
            is_production=is_production,
        )
        risk_data["cvss_vector"] = cvss_vector
        risk_data["severity"] = CVSSService.get_severity(cvss_score)
        risk_data["epss_model_version"] = rec.model_version
        return risk_data


risk_engine = RiskEngine()
