"""Backward-compatibility shim forwarding to `nexus_rules.manager`."""

import backend  # noqa: F401
from nexus_rules.manager import RuleManager, rule_manager

__all__ = ["RuleManager", "rule_manager"]
