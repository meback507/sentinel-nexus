"""Backward-compatibility shim forwarding to `nexus_rules.open_rule_db`."""

import backend  # noqa: F401
from nexus_rules.open_rule_db import COMMUNITY_OPEN_RULES, OpenRuleDatabaseManager, open_rule_db

__all__ = ["COMMUNITY_OPEN_RULES", "OpenRuleDatabaseManager", "open_rule_db"]
