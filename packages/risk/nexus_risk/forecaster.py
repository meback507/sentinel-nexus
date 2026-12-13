"""Incident probability forecaster (`prior_only` / `epss_blend` / `learned`) per Section 12.3."""

from __future__ import annotations

import math
from typing import Iterable, Tuple

from nexus_core.models import Exposure, Finding, Forecast, Reachability, RiskContext

_CWE_30D_PRIORS: dict[str, float] = {
    "CWE-89": 0.14,
    "CWE-78": 0.18,
    "CWE-94": 0.16,
    "CWE-502": 0.15,
    "CWE-798": 0.12,
    "CWE-284": 0.11,
    "CWE-306": 0.11,
    "CWE-918": 0.10,
    "CWE-22": 0.08,
    "CWE-79": 0.05,
    "CWE-119": 0.07,
    "CWE-327": 0.02,
}

_REACH_MULT = {
    Reachability.REACHABLE: 1.35,
    Reachability.IMPORTED: 0.75,
    Reachability.DORMANT: 0.20,
    Reachability.UNKNOWN: 1.00,
}

_EXPOSURE_MULT = {
    Exposure.INTERNET: 1.40,
    Exposure.INTERNAL: 0.75,
    Exposure.OFFLINE: 0.35,
}


def _extrapolate_horizon(p30: float, months: int) -> float:
    p = min(max(p30, 0.0), 0.999)
    return round(min(max(1.0 - ((1.0 - p) ** months), 0.0), 0.999), 4)


def _clamp(v: float) -> float:
    return round(min(max(v, 0.001), 0.999), 4)


class IncidentForecaster:
    """Implements `nexus_core.contracts.Forecaster` with explicit honesty `basis` flag."""

    version = "forecast-v0.1"

    def __init__(self) -> None:
        self._learned_weights: dict[str, float] | None = None
        self._learned_bias: float = -2.2
        self._trained_samples: int = 0

    def fit_synthetic_or_incident_links(self, records: Iterable[tuple[dict[str, float], int]]) -> dict[str, float]:
        """Fits a calibrated logistic survival baseline once >= 100 labeled incident records exist."""
        rows = list(records)
        if len(rows) < 100:
            raise ValueError(f"Need at least 100 incident_links to train learned model; got {len(rows)}.")

        keys = sorted(rows[0][0].keys())
        weights = {k: 0.0 for k in keys}
        bias = 0.0
        lr = 0.15
        for _ in range(120):
            grad_w = {k: 0.0 for k in keys}
            grad_b = 0.0
            for feats, label in rows:
                z = bias + sum(weights[k] * float(feats.get(k, 0.0)) for k in keys)
                z = max(min(z, 20.0), -20.0)
                pred = 1.0 / (1.0 + math.exp(-z))
                err = pred - float(label)
                grad_b += err
                for k in keys:
                    grad_w[k] += err * float(feats.get(k, 0.0))
            n = float(len(rows))
            bias -= lr * (grad_b / n)
            for k in keys:
                weights[k] -= lr * (grad_w[k] / n + 0.001 * weights[k])

        self._learned_weights = weights
        self._learned_bias = bias
        self._trained_samples = len(rows)

        # Compute Brier score vs constant-rate baseline
        pos_rate = sum(y for _, y in rows) / len(rows)
        brier_model = sum(((1.0 / (1.0 + math.exp(-(bias + sum(weights[k] * float(x.get(k, 0.0)) for k in keys))))) - y) ** 2 for x, y in rows) / len(rows)
        brier_const = sum((pos_rate - y) ** 2 for _, y in rows) / len(rows)
        return {"samples": float(len(rows)), "brier_model": round(brier_model, 5), "brier_baseline": round(brier_const, 5)}

    def forecast(self, finding: Finding, ctx: RiskContext) -> Forecast:
        reach_key = ctx.reachability if ctx.reachability != Reachability.UNKNOWN else finding.reachability
        reach_m = _REACH_MULT.get(reach_key, 1.0)
        exp_m = _EXPOSURE_MULT.get(ctx.exposure, 0.75)

        if self._learned_weights is not None and ctx.incident_links_count >= 100:
            feats = {
                "internet": 1.0 if ctx.exposure == Exposure.INTERNET else 0.0,
                "reachable": 1.0 if reach_key == Reachability.REACHABLE else 0.0,
                "variant_norm": min(ctx.variant_count / 5.0, 1.0),
                "severity_norm": min(max((ctx.cvss or finding.cvss_score or 5.0) / 10.0, 0.0), 1.0),
            }
            z = self._learned_bias + sum(self._learned_weights.get(k, 0.0) * v for k, v in feats.items())
            z = max(min(z, 20.0), -20.0)
            p30 = _clamp(1.0 / (1.0 + math.exp(-z)))
            p90 = _extrapolate_horizon(p30, 3)
            p180 = _extrapolate_horizon(p30, 6)
            half_band = 0.08
            lo, hi = _clamp(p90 - half_band), _clamp(p90 + half_band)
            factors: list[Tuple[str, float]] = [(k, round(self._learned_weights.get(k, 0.0) * v, 3)) for k, v in feats.items()]
            expected_loss = round(p90 * ctx.impact_estimate_usd, 2) if ctx.impact_estimate_usd is not None else None
            return Forecast(
                p_30d=p30,
                p_90d=p90,
                p_180d=p180,
                interval_90d=(min(lo, hi), max(lo, hi)),
                expected_loss=expected_loss,
                factors=factors,
                model_version=f"{self.version}-learned",
                basis="learned",
            )

        if finding.cve:
            base_epss = ctx.epss if ctx.epss is not None else finding.epss_score
            if ctx.in_kev or finding.in_kev:
                base_epss = max(base_epss, 0.55)
            p30 = _clamp(base_epss * reach_m * exp_m)
            p90 = _extrapolate_horizon(p30, 3)
            p180 = _extrapolate_horizon(p30, 6)
            lo, hi = _clamp(p90 * 0.6), _clamp(min(0.99, p90 * 1.45))
            factors = [
                ("epss_30d", round(base_epss, 3)),
                ("exposure_mult", round(exp_m - 1.0, 3)),
                ("reachability_mult", round(reach_m - 1.0, 3)),
            ]
            expected_loss = round(p90 * ctx.impact_estimate_usd, 2) if ctx.impact_estimate_usd is not None else None
            return Forecast(
                p_30d=p30,
                p_90d=p90,
                p_180d=p180,
                interval_90d=(min(lo, hi), max(lo, hi)),
                expected_loss=expected_loss,
                factors=factors,
                model_version=f"{self.version}-epss-blend",
                basis="epss_blend",
            )

        cwe_key = (finding.cwe or "").upper()
        base_prior = _CWE_30D_PRIORS.get(cwe_key, 0.04)
        variant_boost = min(0.12, ctx.variant_count * 0.025)
        p30 = _clamp((base_prior + variant_boost) * reach_m * exp_m)
        p90 = _extrapolate_horizon(p30, 3)
        p180 = _extrapolate_horizon(p30, 6)
        lo, hi = _clamp(p90 * 0.45), _clamp(min(0.95, p90 * 1.75))
        factors = [
            ("cwe_prior", round(base_prior, 3)),
            ("exposure_mult", round(exp_m - 1.0, 3)),
            ("reachability_mult", round(reach_m - 1.0, 3)),
            ("variant_surface", round(variant_boost, 3)),
        ]
        expected_loss = round(p90 * ctx.impact_estimate_usd, 2) if ctx.impact_estimate_usd is not None else None
        return Forecast(
            p_30d=p30,
            p_90d=p90,
            p_180d=p180,
            interval_90d=(min(lo, hi), max(lo, hi)),
            expected_loss=expected_loss,
            factors=factors,
            model_version=f"{self.version}-prior",
            basis="prior_only",
        )
