"""Backward-compatibility shim forwarding to `nexus_detectors.secrets`."""

import backend  # noqa: F401
from nexus_detectors.secrets import SecretDetector, SecretScanner

__all__ = ["SecretDetector", "SecretScanner"]
