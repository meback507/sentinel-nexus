"""Backward-compatibility shim forwarding to `nexus_fix.pr_service`."""

import backend  # noqa: F401
from nexus_fix.pr_service import PRService

__all__ = ["PRService"]
