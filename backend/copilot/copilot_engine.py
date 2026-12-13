"""Backward-compatibility shim forwarding to `nexus_llm.copilot`."""

import backend  # noqa: F401
from nexus_llm.copilot import SecurityCopilotEngine

__all__ = ["SecurityCopilotEngine"]
