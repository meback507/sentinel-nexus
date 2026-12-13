"""Backward-compatibility shim forwarding to `nexus_detectors.sca`."""

import backend  # noqa: F401
from nexus_detectors.sca import CURATED_VULN_DB, LICENSE_REGISTRY, SCADetector, SCAEngine

__all__ = ["CURATED_VULN_DB", "LICENSE_REGISTRY", "SCADetector", "SCAEngine"]
