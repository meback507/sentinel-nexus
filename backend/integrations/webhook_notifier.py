"""Backward-compatibility shim forwarding to `nexus_integrations.webhooks`."""

import backend  # noqa: F401
from nexus_integrations.webhooks import WebhookNotifier, verify_github_signature, verify_gitlab_token

__all__ = ["WebhookNotifier", "verify_github_signature", "verify_gitlab_token"]
