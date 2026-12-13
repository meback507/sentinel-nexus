"""Backward-compatibility shim forwarding `backend.ci.quality_gate` to `nexus_integrations.ci_gate`."""

import backend  # noqa: F401
from nexus_integrations.ci_gate import CIQualityGate, QualityGate

__all__ = ["CIQualityGate", "QualityGate"]
