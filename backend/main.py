"""Backward-compatibility ASGI entrypoint forwarding `backend.main:app` to `nexus_api.main:app`."""

import backend  # noqa: F401
from nexus_api.main import app, create_app

__all__ = ["app", "create_app"]
