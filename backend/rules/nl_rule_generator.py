"""Backward-compatibility shim forwarding to `nexus_rules.nl_generator`."""

import backend  # noqa: F401
from nexus_rules.nl_generator import NLRuleGenerator, SemanticConceptMatch, SemanticRuleParser

__all__ = ["NLRuleGenerator", "SemanticConceptMatch", "SemanticRuleParser"]
