"""Backward-compatibility shim forwarding to `nexus_reports.exporters`."""

import backend  # noqa: F401
from nexus_reports.exporters import ReportGenerator

__all__ = ["ReportGenerator"]
