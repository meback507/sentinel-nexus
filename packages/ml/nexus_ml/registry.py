"""Model Registry, Shadow Scoring, Promotion Gates, Audit Sampling & Drift Monitoring (Section 11.5)."""

from __future__ import annotations

import math
import random
from datetime import datetime, timezone
from typing import Dict, List, Literal, Optional

from pydantic import BaseModel, Field


class ModelRecord(BaseModel):
    name: str
    version: str
    stage: Literal["shadow", "active", "retired"] = "shadow"
    metrics: Dict[str, float] = Field(default_factory=dict)
    trained_on_samples: int = 0
    mlflow_run_id: Optional[str] = None
    created_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())


def compute_psi(expected: List[float], actual: List[float], bins: int = 10) -> float:
    """Population Stability Index (PSI) for feature or score drift monitoring."""
    if not expected or not actual:
        return 0.0
    eps = 1e-4
    psi = 0.0
    for b in range(bins):
        lo, hi = b / bins, (b + 1) / bins
        e_cnt = sum(1 for v in expected if lo <= v < hi or (b == bins - 1 and v == 1.0))
        a_cnt = sum(1 for v in actual if lo <= v < hi or (b == bins - 1 and v == 1.0))
        e_pct = max(e_cnt / len(expected), eps)
        a_pct = max(a_cnt / len(actual), eps)
        psi += (a_pct - e_pct) * math.log(a_pct / e_pct)
    return round(psi, 4)


class ModelRegistryService:
    """In-memory / MLflow-compatible shadow-first model lifecycle manager."""

    def __init__(self) -> None:
        self._models: Dict[str, List[ModelRecord]] = {}

    def register(self, record: ModelRecord) -> ModelRecord:
        bucket = self._models.setdefault(record.name, [])
        bucket = [m for m in bucket if m.version != record.version]
        bucket.append(record)
        self._models[record.name] = bucket
        return record

    def list_models(self, name: Optional[str] = None) -> List[ModelRecord]:
        if name:
            return list(self._models.get(name, []))
        return [m for bucket in self._models.values() for m in bucket]

    def get_active(self, name: str) -> Optional[ModelRecord]:
        for m in self._models.get(name, []):
            if m.stage == "active":
                return m
        return None

    def can_promote(self, name: str, version: str) -> tuple[bool, list[str]]:
        """Enforces Section 11.5 promotion gates:
        - AUC-PR >= active AUC-PR
        - ECE <= 0.05
        - Suppressed TP rate <= 0.01 (1%)
        - Shadow findings >= 500 (or shadow_days >= 7)
        """
        cand = next((m for m in self._models.get(name, []) if m.version == version), None)
        if not cand:
            return False, [f"Model {name}:{version} not found."]

        reasons: list[str] = []
        active = self.get_active(name)
        m = cand.metrics

        if m.get("ece", 1.0) > 0.05:
            reasons.append(f"Calibration ECE {m.get('ece')} exceeds max 0.05.")
        if m.get("suppressed_tp_rate", 1.0) > 0.01:
            reasons.append(f"Suppressed TP rate {m.get('suppressed_tp_rate')} exceeds 1% cap.")
        if m.get("shadow_findings", 0) < 500 and m.get("shadow_days", 0) < 7:
            reasons.append("Shadow duration requirement not met (need >= 500 findings or >= 7 days).")
        if active and m.get("auc_pr", 0.0) < active.metrics.get("auc_pr", 0.0):
            reasons.append(
                f"Shadow AUC-PR ({m.get('auc_pr')}) does not beat active ({active.metrics.get('auc_pr')})."
            )
        return len(reasons) == 0, reasons

    def promote(self, name: str, version: str) -> tuple[bool, list[str]]:
        ok, reasons = self.can_promote(name, version)
        if not ok:
            return False, reasons
        for m in self._models.get(name, []):
            if m.stage == "active":
                m.stage = "retired"
            if m.version == version:
                m.stage = "active"
        return True, []

    @staticmethod
    def sample_suppressed_for_audit(suppressed_ids: List[str], rate: float = 0.05, seed: int = 42) -> List[str]:
        if not suppressed_ids:
            return []
        rng = random.Random(seed)
        k = max(1, int(round(len(suppressed_ids) * rate)))
        return rng.sample(suppressed_ids, min(k, len(suppressed_ids)))
