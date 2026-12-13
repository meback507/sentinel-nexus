"""Backward-compatibility shim forwarding to `nexus_integrations.zammad`."""

import backend  # noqa: F401
from nexus_integrations.zammad import ZammadConnector

__all__ = ["ZammadConnector"]
