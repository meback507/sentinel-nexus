"""Backward-compatibility shim forwarding `backend.scheduler` to `nexus_worker.scheduler`."""

import backend  # noqa: F401
from nexus_worker.scheduler import ScanScheduler, scan_scheduler

__all__ = ["ScanScheduler", "scan_scheduler"]
