"""Backward-compatibility shim forwarding to `nexus_detectors.threatgate.crypto`."""

import src.threatgate  # noqa: F401
from nexus_detectors.threatgate.crypto import (
    compute_code_digest,
    embed_seal_into_markdown,
    extract_seal_from_markdown,
    generate_keypair,
    sign_payload,
    verify_payload,
)

__all__ = [
    "compute_code_digest",
    "embed_seal_into_markdown",
    "extract_seal_from_markdown",
    "generate_keypair",
    "sign_payload",
    "verify_payload",
]
