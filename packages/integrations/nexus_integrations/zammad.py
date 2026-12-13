"""Zammad REST API ticketing connector with author-email lookup."""

from __future__ import annotations

import logging
import os
import re
from functools import wraps
from typing import Any, Callable, Dict, Optional

import requests

logger = logging.getLogger("nexus.integrations.zammad")


class _HybridMethod:
    def __init__(self, fn: Callable[..., Any]) -> None:
        self.fn = fn

    def __get__(self, instance: Any, owner: type) -> Callable[..., Any]:
        target = instance if instance is not None else owner()

        @wraps(self.fn)
        def _bound(*args: Any, **kwargs: Any) -> Any:
            return self.fn(target, *args, **kwargs)

        return _bound


class ZammadConnector:
    def __init__(self, url: Optional[str] = None, api_token: Optional[str] = None, group: str = "Security Operations"):
        self.url = (url or os.getenv("ZAMMAD_URL", "")).rstrip("/")
        self.api_token = api_token or os.getenv("ZAMMAD_TOKEN", "")
        self.group = group

    @property
    def is_configured(self) -> bool:
        return bool(self.url and self.api_token)

    @_HybridMethod
    def create_ticket(self, finding: Dict[str, Any], *args: Any, **kwargs: Any) -> Dict[str, Any]:
        author_name = finding.get("author_name") or "Unknown Developer"
        author_email = finding.get("author_email") or "secops@example.local"
        sev = str(finding.get("severity") or "HIGH").upper()
        title = f"[AppSec {sev}] {finding.get('title', 'Vulnerability')} ({finding.get('file_path')})"

        assigned_username = finding.get("ticket_assigned_to") or author_name
        assigned_email = finding.get("ticket_assigned_email") or author_email
        if author_email:
            try:
                from nexus_db import db

                matched = db.get_user_by_email(author_email)
                if matched:
                    assigned_username = matched.get("username", assigned_username)
                    assigned_email = matched.get("email", assigned_email)
            except Exception:
                pass

        if not self.is_configured:
            num = int(re.sub(r"[^0-9]", "", str(finding.get("id", "4001")))[-4:] or "4001")
            return {
                "success": True,
                "status": "simulated",
                "simulated": True,
                "ticket_id": f"ZMD-{num}",
                "url": f"https://zammad.example.local/#ticket/zoom/{num}",
                "assigned_to": assigned_username,
                "assigned_email": assigned_email,
                "assignee": assigned_username,
            }

        payload = {
            "title": title,
            "group": self.group,
            "customer": assigned_email,
            "article": {
                "subject": title,
                "body": (
                    f"Severity: {sev}\nFile: {finding.get('file_path')}:{finding.get('line_start')}\n"
                    f"Author: {author_name} <{author_email}>\nRemediation: {finding.get('remediation', '')}"
                ),
                "type": "note",
                "internal": False,
            },
        }
        try:
            resp = requests.post(
                f"{self.url}/api/v1/tickets",
                json=payload,
                headers={"Authorization": f"Token token={self.api_token}", "Content-Type": "application/json"},
                timeout=10,
            )
            if resp.status_code in (200, 201):
                data = resp.json()
                tid = str(data.get("number") or data.get("id"))
                return {
                    "success": True,
                    "status": "created",
                    "simulated": False,
                    "ticket_id": f"ZMD-{tid}",
                    "url": f"{self.url}/#ticket/zoom/{data.get('id')}",
                    "assigned_to": assigned_username,
                    "assigned_email": assigned_email,
                    "assignee": assigned_username,
                }
            return {"success": False, "status": "error", "error": resp.text}
        except Exception as exc:
            return {"success": False, "status": "error", "error": str(exc)}
