"""Backward-compatibility shim forwarding to `nexus_risk.scorer`."""

import backend  # noqa: F401
from nexus_risk.scorer import NexusRiskScorer, RiskEngine, risk_engine

__all__ = ["NexusRiskScorer", "RiskEngine", "risk_engine"]
