"""Backward-compatibility shim forwarding to `nexus_detectors.threatgate.delta`."""

import src.threatgate  # noqa: F401
from nexus_detectors.threatgate.delta import compute_delta, format_delta_summary, parse_threats_from_markdown

__all__ = ["compute_delta", "format_delta_summary", "parse_threats_from_markdown"]
