"""Backward-compatibility shim forwarding `backend.ci.policy_studio` to `nexus_integrations.ci_gate`."""

import backend  # noqa: F401
from nexus_integrations.ci_gate import DEFAULT_POLICY, PolicyStudio, policy_studio

__all__ = ["DEFAULT_POLICY", "PolicyStudio", "policy_studio"]
