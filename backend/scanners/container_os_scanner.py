"""Backward-compatibility shim forwarding to `nexus_detectors.iac`."""

import backend  # noqa: F401
from nexus_detectors.iac import ContainerOSScanner

__all__ = ["ContainerOSScanner"]
