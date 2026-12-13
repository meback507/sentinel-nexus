"""False Positive Model implementing `nexus_core.contracts.FalsePositiveModel` (Section 11)."""

from __future__ import annotations

import math
from typing import Any, Iterable, List, Tuple

from nexus_core.models import FPScore, FeatureVector, Finding, FindingStatus


def compute_ece(probs: List[float], labels: List[int], n_bins: int = 10) -> float:
    """Computes Expected Calibration Error (ECE) over predicted probabilities and binary labels."""
    if not probs or len(probs) != len(labels):
        return 0.0
    total = len(probs)
    ece = 0.0
    for b in range(n_bins):
        lo, hi = b / n_bins, (b + 1) / n_bins
        idxs = [i for i, p in enumerate(probs) if (lo <= p < hi or (b == n_bins - 1 and p == 1.0))]
        if not idxs:
            continue
        avg_p = sum(probs[i] for i in idxs) / len(idxs)
        avg_y = sum(labels[i] for i in idxs) / len(idxs)
        ece += (len(idxs) / total) * abs(avg_p - avg_y)
    return round(ece, 4)


class NexusFPModel:
    """Calibrated FP classifier with cold-start prior and human-label training gate."""

    def __init__(self, version: str = "fp-prior-v0.1") -> None:
        self.version = version
        self._weights: dict[str, float] | None = None
        self._bias: float = -0.8

    @staticmethod
    def _vector_to_dict(f: FeatureVector) -> dict[str, float]:
        return {
            "is_test_file": 1.0 if f.is_test_file else 0.0,
            "is_generated": 1.0 if f.is_generated else 0.0,
            "is_vendored": 1.0 if f.is_vendored else 0.0,
            "dormant": 0.0 if f.reachable else 1.0,
            "sanitizer_present": 1.0 if f.sanitizer_count > 0 else 0.0,
            "low_rule_prec": max(0.0, 1.0 - f.rule_hist_precision),
            "author_fp_rate": f.author_hist_fp_rate,
            "variant_confirmed": min(1.0, f.confirmed_variants_count / 3.0),
            "severity_num": f.severity_num,
        }

    @staticmethod
    def filter_valid_human_labels(
        events: Iterable[tuple[FeatureVector, str, str]],
    ) -> list[tuple[FeatureVector, int]]:
        """Enforces Section 11.3: ONLY human labels ('confirmed'/'fixed' -> 0, 'false_positive' -> 1).

        'accepted' risk and machine actors ('llm:*', 'ml:*') are strictly excluded from training labels.
        """
        out: list[tuple[FeatureVector, int]] = []
        for fv, actor, action in events:
            if actor.startswith(("llm:", "ml:")):
                continue
            if action in (FindingStatus.CONFIRMED.value, FindingStatus.FIXED.value, "confirmed", "fixed", "true_positive"):
                out.append((fv, 0))  # not a false positive
            elif action in (FindingStatus.FALSE_POSITIVE.value, "false_positive"):
                out.append((fv, 1))  # is false positive
        return out

    def train(self, labeled_samples: List[Tuple[FeatureVector, int]]) -> dict[str, float]:
        """Trains calibrated model once >= 300 human labels with >= 50 per class exist (Section 11.3)."""
        pos = sum(1 for _, y in labeled_samples if y == 1)
        neg = sum(1 for _, y in labeled_samples if y == 0)
        if len(labeled_samples) < 300 or pos < 50 or neg < 50:
            raise ValueError(
                f"Cold-start guard: need >=300 labels with >=50 per class (got total={len(labeled_samples)}, fp={pos}, tp={neg})."
            )

        keys = sorted(self._vector_to_dict(labeled_samples[0][0]).keys())
        weights = {k: 0.0 for k in keys}
        bias = 0.0
        lr = 0.2
        for _ in range(150):
            gw = {k: 0.0 for k in keys}
            gb = 0.0
            for fv, y in labeled_samples:
                x = self._vector_to_dict(fv)
                z = max(min(bias + sum(weights[k] * x[k] for k in keys), 20.0), -20.0)
                p = 1.0 / (1.0 + math.exp(-z))
                err = p - float(y)
                gb += err
                for k in keys:
                    gw[k] += err * x[k]
            n = float(len(labeled_samples))
            bias -= lr * (gb / n)
            for k in keys:
                weights[k] -= lr * ((gw[k] / n) + 0.001 * weights[k])

        self._weights = weights
        self._bias = bias
        self.version = "fp-logreg-v1.0"
        probs = [self.score_features(fv).p_false_positive for fv, _ in labeled_samples]
        ys = [y for _, y in labeled_samples]
        return {"samples": float(len(labeled_samples)), "ece": compute_ece(probs, ys)}

    def export_state(self) -> dict[str, Any]:
        """Serialize calibrated weights, bias, and isotonic calibration bins for model registry."""
        return {
            "version": self.version,
            "weights": self._weights,
            "bias": self._bias,
            "calibration_bins": list(getattr(self, "_calibration_bins", []) or []),
        }

    def load_state(self, state: dict[str, Any]) -> None:
        """Restore previously trained weights & isotonic calibration bins into this model instance."""
        if state.get("weights"):
            self._weights = {str(k): float(v) for k, v in dict(state["weights"]).items()}
            self._bias = float(state.get("bias", 0.0))
            self.version = str(state.get("version") or self.version)
            self._calibration_bins = [
                (float(b[0]), float(b[1])) for b in (state.get("calibration_bins") or []) if len(b) == 2
            ]

    def fit_calibration(self, probs: list[float], labels: list[int]) -> list[tuple[float, float]]:
        bins = fit_isotonic_calibrator(probs, labels)
        self._calibration_bins = bins
        return bins

    def score_features(self, features: FeatureVector) -> FPScore:
        x = self._vector_to_dict(features)
        if self._weights is not None:
            contribs = [(k, round(self._weights.get(k, 0.0) * v, 4)) for k, v in x.items()]
            z = max(min(self._bias + sum(c for _, c in contribs), 20.0), -20.0)
            p_fp = round(1.0 / (1.0 + math.exp(-z)), 4)
            cal_bins = getattr(self, "_calibration_bins", None)
            if cal_bins:
                p_fp = round(apply_isotonic_calibrator(p_fp, cal_bins), 4)
            top = sorted(contribs, key=lambda t: abs(t[1]), reverse=True)[:5]
            return FPScore(p_false_positive=p_fp, model_version=self.version, top_factors=top)

        # Deterministic cold-start prior scoring
        factors: list[tuple[str, float]] = []
        raw = 0.15
        if x["is_test_file"] > 0:
            raw += 0.45
            factors.append(("is_test_file", 0.45))
        if x["is_generated"] > 0 or x["is_vendored"] > 0:
            raw += 0.35
            factors.append(("generated_or_vendored", 0.35))
        if x["dormant"] > 0:
            raw += 0.30
            factors.append(("dormant_dependency", 0.30))
        if x["sanitizer_present"] > 0:
            raw += 0.25
            factors.append(("sanitizer_on_path", 0.25))
        if x["variant_confirmed"] > 0:
            delta = -0.20 * x["variant_confirmed"]
            raw += delta
            factors.append(("confirmed_variants", round(delta, 3)))
        if x["severity_num"] >= 0.9:
            raw -= 0.08
            factors.append(("high_severity", -0.08))

        p_fp = round(min(max(raw, 0.02), 0.96), 4)
        return FPScore(p_false_positive=p_fp, model_version=self.version, top_factors=factors[:5])

    def score(self, finding: Finding, features: FeatureVector) -> FPScore:
        return self.score_features(features)


def fit_isotonic_calibrator(probs: list[float], labels: list[int]) -> list[tuple[float, float]]:
    """Pure-Python Pool Adjacent Violators (PAV) monotonic isotonic calibration curve."""
    if not probs or len(probs) != len(labels):
        return []
    pairs = sorted(zip([float(p) for p in probs], [int(y) for y in labels]), key=lambda x: x[0])
    blocks: list[list[float]] = []
    for x, y in pairs:
        blocks.append([float(y), 1.0, float(x)])
        while len(blocks) >= 2:
            prev_mean = blocks[-2][0] / blocks[-2][1]
            curr_mean = blocks[-1][0] / blocks[-1][1]
            if prev_mean <= curr_mean:
                break
            b_last = blocks.pop()
            blocks[-1][0] += b_last[0]
            blocks[-1][1] += b_last[1]
            blocks[-1][2] = max(blocks[-1][2], b_last[2])
    return [
        (round(b[2], 4), round(min(max(b[0] / b[1], 0.01), 0.99), 4))
        for b in blocks
    ]


def apply_isotonic_calibrator(prob: float, curve: list[tuple[float, float]]) -> float:
    if not curve:
        return float(prob)
    for threshold, cal_val in curve:
        if prob <= threshold:
            return cal_val
    return curve[-1][1]


def reliability_diagram_bins(probs: list[float], labels: list[int], n_bins: int = 10) -> list[dict[str, float]]:
    """Return binned predicted-vs-observed empirical frequencies for W8 reliability curves."""
    if not probs or len(probs) != len(labels):
        return []
    bins: list[dict[str, float]] = []
    for i in range(n_bins):
        lo = i / n_bins
        hi = (i + 1) / n_bins
        in_bin = [
            (p, y)
            for p, y in zip(probs, labels)
            if (lo <= p < hi) or (i == n_bins - 1 and p == 1.0)
        ]
        if not in_bin:
            bins.append({"bin_mid": round((lo + hi) / 2.0, 2), "avg_pred": 0.0, "empirical": 0.0, "count": 0})
        else:
            avg_p = sum(p for p, _ in in_bin) / len(in_bin)
            emp = sum(y for _, y in in_bin) / len(in_bin)
            bins.append(
                {
                    "bin_mid": round((lo + hi) / 2.0, 2),
                    "avg_pred": round(avg_p, 4),
                    "empirical": round(emp, 4),
                    "count": len(in_bin),
                }
            )
    return bins
