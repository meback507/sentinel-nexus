"""Webhook notifier + inbound GitHub/GitLab HMAC signature and replay verification."""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import os
import socket
import time
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

import requests


def validate_webhook_url(url: str, *, allow_private_in_dev: bool = False) -> None:
    """Block SSRF against loopback, link-local metadata, and private networks."""
    parsed = urlparse(url)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise ValueError(f"Invalid webhook URL scheme/host: {url}")
    if allow_private_in_dev:
        return
    try:
        addr = ipaddress.ip_address(socket.gethostbyname(parsed.hostname))
    except Exception:
        return
    if addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_reserved or addr.is_multicast:
        raise ValueError(f"Webhook target resolves to blocked network: {addr}")


class WebhookReplayGuard:
    """In-memory replay protection for webhook delivery IDs and timestamps."""

    def __init__(self, max_age_seconds: int = 300):
        self.max_age_seconds = max_age_seconds
        self._seen: dict[str, float] = {}

    def verify_and_record(self, delivery_id: str, timestamp: Optional[int | float | str] = None) -> tuple[bool, str]:
        now = time.time()
        # Prune expired entries
        expired = [k for k, ts in self._seen.items() if now - ts > self.max_age_seconds]
        for k in expired:
            del self._seen[k]

        if timestamp is not None:
            try:
                ts_val = float(timestamp)
            except (TypeError, ValueError):
                return False, "Invalid webhook timestamp"
            if abs(now - ts_val) > self.max_age_seconds:
                return False, "Webhook timestamp outside replay window"

        if delivery_id:
            if delivery_id in self._seen:
                return False, "Duplicate webhook delivery ID (replay detected)"
            self._seen[delivery_id] = now
        return True, "ok"


replay_guard = WebhookReplayGuard()


def verify_github_signature(payload_body: bytes, signature_header: str, secret: str) -> bool:
    """Constant-time validation for X-Hub-Signature-256 = sha256=<hex>."""
    if not secret or not signature_header or not signature_header.startswith("sha256="):
        return False
    expected = "sha256=" + hmac.new(secret.encode("utf-8"), payload_body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, signature_header.strip())


def verify_gitlab_token(token_header: str, secret: str) -> bool:
    """Constant-time validation for X-Gitlab-Token."""
    if not secret or not token_header:
        return False
    return hmac.compare_digest(token_header.strip(), secret)


class WebhookNotifier:
    """Manages Slack, MS Teams, Discord, and HMAC-signed generic webhooks."""

    DEFAULT_CONFIG: Dict[str, Any] = {
        "webhooks": [
            {
                "id": "wh-slack-secops",
                "name": "SecOps Slack Alerts",
                "type": "slack",
                "url": "",
                "enabled": False,
                "events": ["critical_finding", "scan_completed", "sla_digest", "sla_breach"],
            }
        ],
        "hmac_secret": "",
        "auto_scan_on_webhook": True,
        "auto_register_projects": True,
    }

    def __init__(self, config: Optional[Dict[str, Any]] = None):
        self.config = config or dict(self.DEFAULT_CONFIG)

    def send_alert(self, event_type: str, payload: Dict[str, Any]) -> List[Dict[str, Any]]:
        results: List[Dict[str, Any]] = []
        secret = self.config.get("hmac_secret") or os.getenv("WEBHOOK_HMAC_SECRET", "")
        raw_body = json.dumps({"event": event_type, "payload": payload}, sort_keys=True).encode("utf-8")
        sig = hmac.new(secret.encode("utf-8"), raw_body, hashlib.sha256).hexdigest() if secret else ""

        for wh in self.config.get("webhooks", []):
            if not wh.get("enabled"):
                continue
            if wh.get("events") and event_type not in wh["events"]:
                continue
            url = wh.get("url", "")
            if not url:
                results.append({"webhook_id": wh.get("id"), "status": "skipped", "reason": "no_url"})
                continue
            try:
                validate_webhook_url(url)
                headers = {"Content-Type": "application/json"}
                if sig:
                    headers["X-Nexus-Signature-256"] = f"sha256={sig}"
                resp = requests.post(url, data=raw_body, headers=headers, timeout=6)
                results.append({"webhook_id": wh.get("id"), "status": "sent", "http_status": resp.status_code})
            except Exception as exc:
                results.append({"webhook_id": wh.get("id"), "status": "error", "error": str(exc)})
        return results

    @staticmethod
    def sign_chatops_payload(payload_str: str, secret: Optional[str] = None) -> str:
        sec = (secret if secret is not None else os.getenv("WEBHOOK_HMAC_SECRET", "")) or "nexus-chatops-dev"
        return "sha256=" + hmac.new(sec.encode("utf-8"), payload_str.encode("utf-8"), hashlib.sha256).hexdigest()

    @staticmethod
    def verify_chatops_signature(raw_body: bytes, signature_header: str, secret: Optional[str] = None) -> bool:
        sec = (secret if secret is not None else os.getenv("WEBHOOK_HMAC_SECRET", "")) or "nexus-chatops-dev"
        if not signature_header or not signature_header.startswith("sha256="):
            return False
        expected = "sha256=" + hmac.new(sec.encode("utf-8"), raw_body, hashlib.sha256).hexdigest()
        return hmac.compare_digest(expected, signature_header.strip())

    @classmethod
    def build_chatops_card(
        cls,
        finding: Dict[str, Any],
        *,
        callback_url: str = "/api/v1/integrations/webhooks/chatops/action",
        provider: str = "slack",
        secret: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Build signed interactive Slack Block Kit or Microsoft Teams Adaptive Card for alert triage."""
        fid = str(finding.get("id") or "unknown")
        sev = str(finding.get("severity") or "HIGH").upper()
        title = str(finding.get("title") or "Security Alert")
        loc = f"{finding.get('file_path', 'unknown')}:{finding.get('line_start', 1)}"

        def _signed(act: str) -> Dict[str, str]:
            body = json.dumps({"finding_id": fid, "action": act}, sort_keys=True)
            return {"value": body, "signature": cls.sign_chatops_payload(body, secret=secret)}

        confirm_tok = _signed("confirm")
        suppress_tok = _signed("suppress")
        fix_tok = _signed("open_pr")

        if provider.lower() == "teams":
            return {
                "type": "message",
                "attachments": [{
                    "contentType": "application/vnd.microsoft.card.adaptive",
                    "content": {
                        "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
                        "type": "AdaptiveCard",
                        "version": "1.4",
                        "body": [
                            {"type": "TextBlock", "size": "Medium", "weight": "Bolder", "text": f"[{sev}] {title}"},
                            {"type": "TextBlock", "text": f"Location: `{loc}` | Finding `{fid}`", "wrap": True},
                        ],
                        "actions": [
                            {"type": "Action.Http", "title": "Confirm Finding", "method": "POST", "url": callback_url, "body": confirm_tok["value"], "headers": [{"name": "X-Nexus-Signature-256", "value": confirm_tok["signature"]}]},
                            {"type": "Action.Http", "title": "Suppress (FP)", "method": "POST", "url": callback_url, "body": suppress_tok["value"], "headers": [{"name": "X-Nexus-Signature-256", "value": suppress_tok["signature"]}]},
                            {"type": "Action.Http", "title": "Open Verified PR", "method": "POST", "url": callback_url, "body": fix_tok["value"], "headers": [{"name": "X-Nexus-Signature-256", "value": fix_tok["signature"]}]},
                        ],
                    },
                }],
            }

        return {
            "blocks": [
                {"type": "header", "text": {"type": "plain_text", "text": f"Sentinel Nexus [{sev}]: {title}"}},
                {"type": "section", "text": {"type": "mrkdwn", "text": f"*Location:* `{loc}`\n*Finding:* `{fid}`\n*Rule:* `{finding.get('rule_id', 'rule')}`"}},
                {
                    "type": "actions",
                    "elements": [
                        {"type": "button", "text": {"type": "plain_text", "text": "Confirm"}, "style": "danger", "action_id": "nexus_confirm", "value": confirm_tok["value"], "url_signature": confirm_tok["signature"]},
                        {"type": "button", "text": {"type": "plain_text", "text": "Suppress"}, "action_id": "nexus_suppress", "value": suppress_tok["value"], "url_signature": suppress_tok["signature"]},
                        {"type": "button", "text": {"type": "plain_text", "text": "Open Verified PR"}, "style": "primary", "action_id": "nexus_open_pr", "value": fix_tok["value"], "url_signature": fix_tok["signature"]},
                    ],
                },
            ],
            "callback_url": callback_url,
            "signatures": {"confirm": confirm_tok["signature"], "suppress": suppress_tok["signature"], "open_pr": fix_tok["signature"]},
        }
