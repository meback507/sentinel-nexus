"""Backward-compatibility shim forwarding to `nexus_reports.taxonomy`."""

import backend  # noqa: F401
from nexus_reports.taxonomy import STANDARDS_CATALOG, map_finding_to_standards

__all__ = ["STANDARDS_CATALOG", "map_finding_to_standards"]
