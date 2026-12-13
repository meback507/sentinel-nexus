"""Backward-compatibility shim forwarding to `nexus_detectors.sca`."""

import backend  # noqa: F401
from nexus_detectors.sca import DependencyGraphBuilder

__all__ = ["DependencyGraphBuilder"]
