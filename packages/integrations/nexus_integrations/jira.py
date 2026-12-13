"""Jira REST API v3 connector with author-email lookup and simulated/dry-run fallback."""

from __future__ import annotations

import logging
import os
import re
from functools import wraps
from typing import Any, Callable, Dict, Optional

import requests

logger = logging.getLogger("nexus.integrations.jira")


class _HybridMethod:
    """Descriptor allowing a method to be called on either an instance or the class."""

    def __init__(self, fn: Callable[..., Any]) -> None:
        self.fn = fn

    def __get__(self, instance: Any, owner: type) -> Callable[..., Any]:
        target = instance if instance is not None else owner()

        @wraps(self.fn)
        def _bound(*args: Any, **kwargs: Any) -> Any:
            return self.fn(target, *args, **kwargs)

        return _bound


class JiraConnector:
    def __init__(
        self,
        url: Optional[str] = None,
        email: Optional[str] = None,
        api_token: Optional[str] = None,
        project_key: str = "SEC",
        issue_type: str = "Security",
    ):
        self.url = (url or os.getenv("JIRA_URL", "")).rstrip("/")
        self.email = email or os.getenv("JIRA_EMAIL", "")
        self.api_token = api_token or os.getenv("JIRA_API_TOKEN", "")
        self.project_key = project_key or os.getenv("JIRA_PROJECT_KEY", "SEC")
        self.issue_type = issue_type

    @property
    def is_configured(self) -> bool:
        return bool(self.url and self.email and self.api_token)

    def _get_assignee_account_id(self, author_email: Optional[str]) -> Optional[str]:
        if not author_email or not self.is_configured:
            return None
        try:
            resp = requests.get(
                f"{self.url}/rest/api/3/user/search",
                params={"query": author_email},
                auth=(self.email, self.api_token),
                headers={"Accept": "application/json"},
                timeout=8,
            )
            if resp.status_code == 200:
                users = resp.json()
                if users:
                    return users[0].get("accountId")
        except Exception as exc:
            logger.debug("Jira user lookup skipped: %s", exc)
        return None

    @_HybridMethod
    def create_issue(self, finding: Dict[str, Any]) -> Dict[str, Any]:
        author_name = finding.get("author_name") or "Unknown Developer"
        author_email = finding.get("author_email") or ""
        sev = str(finding.get("severity") or "HIGH").upper()
        priority_name = {"CRITICAL": "Highest", "HIGH": "High", "MEDIUM": "Medium", "LOW": "Low"}.get(sev, "Medium")
        summary = f"[{sev}] {finding.get('title', 'Vulnerability')} in {finding.get('file_path', 'unknown')}"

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
            raw_id = re.sub(r"[^A-Za-z0-9]", "", str(finding.get("id", "001")))[-4:] or "101"
            key = f"{self.project_key}-{raw_id.upper()}"
            return {
                "success": True,
                "status": "simulated",
                "simulated": True,
                "key": key,
                "ticket_id": key,
                "url": f"https://jira.example.local/browse/{key}",
                "assigned_to": assigned_username,
                "assigned_email": assigned_email,
                "assignee": assigned_username,
                "priority": priority_name,
            }

        account_id = self._get_assignee_account_id(assigned_email)
        body_text = (
            f"Summary: {summary}\n"
            f"Severity: {sev} (CVSS {finding.get('cvss_score', 'N/A')}, EPSS {finding.get('epss_score', 'N/A')})\n"
            f"File: {finding.get('file_path')}:{finding.get('line_start') or finding.get('start_line')}\n"
            f"Author: {author_name} <{author_email}>\n"
            f"Description: {finding.get('description', '')}\n"
            f"Remediation: {finding.get('remediation', '')}\n"
        )
        payload: Dict[str, Any] = {
            "fields": {
                "project": {"key": self.project_key},
                "summary": summary[:250],
                "issuetype": {"name": self.issue_type},
                "priority": {"name": priority_name},
                "description": {
                    "type": "doc",
                    "version": 1,
                    "content": [{"type": "paragraph", "content": [{"type": "text", "text": body_text}]}],
                },
            }
        }
        if account_id:
            payload["fields"]["assignee"] = {"accountId": account_id}

        try:
            resp = requests.post(
                f"{self.url}/rest/api/3/issue",
                json=payload,
                auth=(self.email, self.api_token),
                headers={"Accept": "application/json", "Content-Type": "application/json"},
                timeout=10,
            )
            if resp.status_code in (200, 201):
                key = resp.json().get("key")
                return {
                    "success": True,
                    "status": "created",
                    "simulated": False,
                    "key": key,
                    "ticket_id": key,
                    "url": f"{self.url}/browse/{key}",
                    "assigned_to": assigned_username,
                    "assigned_email": assigned_email,
                    "assignee": assigned_username,
                    "priority": priority_name,
                }
            return {"success": False, "status": "error", "error": resp.text, "status_code": resp.status_code}
        except Exception as exc:
            return {"success": False, "status": "error", "error": str(exc)}

    @_HybridMethod
    def create_ticket(self, finding: Dict[str, Any], *args: Any, **kwargs: Any) -> Dict[str, Any]:
        """Legacy alias for `create_issue` preserving class/instance call compatibility."""
        return self.create_issue(finding)
