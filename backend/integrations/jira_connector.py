"""Backward-compatibility shim forwarding to `nexus_integrations.jira`."""

import backend  # noqa: F401
from nexus_integrations.jira import JiraConnector

__all__ = ["JiraConnector"]
