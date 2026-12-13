"""Backward-compatibility shim forwarding to `nexus_reports.sbom`."""

import backend  # noqa: F401
from nexus_reports.sbom import SBOMDriftEngine

__all__ = ["SBOMDriftEngine"]
