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
                "events": ["critical_finding", "scan_completed"],
            }
        ],
        "hmac_secret": "",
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
