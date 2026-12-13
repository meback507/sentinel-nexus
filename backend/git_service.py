"""Backward-compatibility shim forwarding `backend.git_service` to `nexus_ingest.git_client`."""

import backend  # noqa: F401
from nexus_ingest.git_client import GitService

__all__ = ["GitService"]
