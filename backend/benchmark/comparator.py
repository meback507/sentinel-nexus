"""Backward-compatibility shim forwarding to `nexus_reports.benchmark`."""

import backend  # noqa: F401
from nexus_reports.benchmark import BenchmarkComparator

__all__ = ["BenchmarkComparator"]
