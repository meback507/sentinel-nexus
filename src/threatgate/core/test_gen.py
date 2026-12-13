"""Backward-compatibility shim forwarding to `nexus_detectors.threatgate.test_gen`."""

import src.threatgate  # noqa: F401
from nexus_detectors.threatgate.test_gen import generate_security_regression_test

__all__ = ["generate_security_regression_test"]
