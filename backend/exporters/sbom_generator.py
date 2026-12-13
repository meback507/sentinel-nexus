"""Backward-compatibility shim forwarding to `nexus_reports.sbom`."""

import backend  # noqa: F401
from nexus_reports.sbom import SBOMGenerator, sbom_generator

__all__ = ["SBOMGenerator", "sbom_generator"]
