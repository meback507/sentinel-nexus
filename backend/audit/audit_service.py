"""Backward-compatibility shim forwarding to `nexus_reports.audit`."""

import backend  # noqa: F401
from nexus_reports.audit import AuditService

__all__ = ["AuditService"]
