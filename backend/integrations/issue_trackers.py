"""Backward-compatibility shim forwarding to `nexus_integrations.issue_trackers`."""

import backend  # noqa: F401
from nexus_integrations.issue_trackers import IssueTrackerManager, issue_tracker

__all__ = ["IssueTrackerManager", "issue_tracker"]
