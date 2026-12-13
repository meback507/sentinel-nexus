"""Backward-compatibility shim forwarding to `nexus_detectors.apispec`."""

import backend  # noqa: F401
from nexus_detectors.apispec import APISecEngine, APISpecDetector

__all__ = ["APISecEngine", "APISpecDetector"]
