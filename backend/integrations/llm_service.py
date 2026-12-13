"""Backward-compatibility shim forwarding to `nexus_llm.gateway`."""

import backend  # noqa: F401
from nexus_llm.gateway import DefaultLLMGateway, LLMService, llm_gateway

__all__ = ["DefaultLLMGateway", "LLMService", "llm_gateway"]
