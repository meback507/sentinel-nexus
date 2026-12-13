"""Preserved ThreatGate Ed25519 cryptographic sealing, STRIDE engine, delta, and regression test generator."""

from .crypto import (
    SEAL_HEADER,
    SEAL_REGEX,
    compute_code_digest,
    embed_seal_into_markdown,
    extract_seal_from_markdown,
    generate_keypair,
    sign_payload,
    verify_payload,
)
from .delta import compute_delta, format_delta_summary, parse_threats_from_markdown
from .engine import ThreatEngine, ThreatGateDetector
from .repo_engine import ThreatModelEngine
from .schemas import Severity, StrideCategory, ThreatDeltaReport, ThreatItem, ThreatModelReport
from .test_gen import generate_security_regression_test

__all__ = [
    "SEAL_HEADER",
    "SEAL_REGEX",
    "compute_code_digest",
    "embed_seal_into_markdown",
    "extract_seal_from_markdown",
    "generate_keypair",
    "sign_payload",
    "verify_payload",
    "compute_delta",
    "format_delta_summary",
    "parse_threats_from_markdown",
    "ThreatEngine",
    "ThreatGateDetector",
    "ThreatModelEngine",
    "Severity",
    "StrideCategory",
    "ThreatDeltaReport",
    "ThreatItem",
    "ThreatModelReport",
    "generate_security_regression_test",
]
