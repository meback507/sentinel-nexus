"""Backward-compatibility shim forwarding to `nexus_reports.compliance`."""

import backend  # noqa: F401
from nexus_reports.compliance import ComplianceFrameworkEngine

__all__ = ["ComplianceFrameworkEngine"]
