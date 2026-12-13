"""Backward-compatibility shim forwarding to `nexus_detectors.runtime_plugins`."""

import backend  # noqa: F401
from nexus_detectors.runtime_plugins import AppSecPlaygroundEngine

__all__ = ["AppSecPlaygroundEngine"]
