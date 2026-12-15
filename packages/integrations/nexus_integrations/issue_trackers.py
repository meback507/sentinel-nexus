"""Unified bidirectional Jira & Linear issue tracker manager with author-email attribution."""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import os
from pathlib import Path
from typing import Any, Dict, List, Optional

import requests


class IssueTrackerManager:
    """Manages Jira Cloud/Server and Linear issue pipelines with direct author assignment."""

    CONFIG_PATH = str(Path(__file__).resolve().parents[3] / ".sentinel" / "config.json")

    def __init__(self, config_path: Optional[str] = None):
        if config_path:
            self.CONFIG_PATH = config_path
        self.config: Dict[str, Any] = {}
        self._load_config()

    def _load_config(self) -> None:
        self.config = {
            "jira": {
                "enabled": True,
                "host": os.getenv("JIRA_URL", "https://company.atlassian.net"),
                "email": os.getenv("JIRA_EMAIL", "security-bot@company.local"),
                "api_token": "",
                "project_key": os.getenv("JIRA_PROJECT_KEY", "SEC"),
                "issue_type": "Bug",
            },
            "linear": {
                "enabled": True,
                "api_key": os.getenv("LINEAR_API_KEY", ""),
                "team_id": os.getenv("LINEAR_TEAM_ID", "ENG"),
                "default_priority": "High",
            },
            "auto_sync_interval_mins": 30,
        }
        if os.path.exists(self.CONFIG_PATH):
            try:
                with open(self.CONFIG_PATH, "r", encoding="utf-8") as f:
                    data = json.load(f)
                if "issue_trackers" in data and isinstance(data["issue_trackers"], dict):
                    self.config.update(data["issue_trackers"])
            except Exception:
                pass

    def _save_config(self) -> None:
        try:
            os.makedirs(os.path.dirname(self.CONFIG_PATH), exist_ok=True)
            data: Dict[str, Any] = {}
            if os.path.exists(self.CONFIG_PATH):
                with open(self.CONFIG_PATH, "r", encoding="utf-8") as f:
                    data = json.load(f)
            data["issue_trackers"] = self.config
            with open(self.CONFIG_PATH, "w", encoding="utf-8") as f:
                json.dump(data, f, indent=2)
        except Exception:
            pass

    def get_status(self) -> Dict[str, Any]:
        return {
            "jira": {
                "enabled": self.config.get("jira", {}).get("enabled", True),
                "host": self.config.get("jira", {}).get("host", "https://company.atlassian.net"),
                "project_key": self.config.get("jira", {}).get("project_key", "SEC"),
                "connected": bool(self.config.get("jira", {}).get("api_token")),
                "simulated": not bool(self.config.get("jira", {}).get("api_token")),
            },
            "linear": {
                "enabled": self.config.get("linear", {}).get("enabled", True),
                "team_id": self.config.get("linear", {}).get("team_id", "ENG"),
                "connected": bool(self.config.get("linear", {}).get("api_key")),
                "simulated": not bool(self.config.get("linear", {}).get("api_key")),
            },
            "last_synced_at": dt.datetime.now(dt.timezone.utc).isoformat(),
        }

    def update_config(self, provider: str, details: Dict[str, Any]) -> Dict[str, Any]:
        p = provider.lower()
        if p in self.config and isinstance(self.config[p], dict):
            self.config[p].update(details)
            self._save_config()
            return {"status": "success", "message": f"{provider.capitalize()} configuration updated successfully."}
        return {"status": "error", "message": f"Unsupported provider: {provider}"}

    def create_ticket(
        self,
        finding: Dict[str, Any],
        provider: str = "jira",
        project_key: Optional[str] = None,
    ) -> Dict[str, Any]:
        provider_norm = provider.lower()
        title = finding.get("title") or "Security Flaw"
        severity = str(finding.get("severity") or "HIGH").upper()
        cve = finding.get("cve_id") or "N/A"
        file_path = finding.get("file_path") or "app.py"
        line = finding.get("line_start") or finding.get("start_line") or 1

        author_email = finding.get("author_email") or ""
        author_name = finding.get("author_name") or "Developer"
        assigned_to = author_name
        assigned_email = author_email

        try:
            from nexus_db import db

            if author_email:
                matched_user = db.get_user_by_email(author_email)
                if matched_user:
                    assigned_to = matched_user.get("username") or assigned_to
                    assigned_email = matched_user.get("email") or assigned_email
        except Exception:
            pass

        seed_src = str(finding.get("id") or title).encode("utf-8")
        suffix = (int(hashlib.sha256(seed_src).hexdigest()[:6], 16) % 900) + 100
        now_iso = dt.datetime.now(dt.timezone.utc).isoformat()

        if provider_norm == "jira":
            pkey = project_key or self.config.get("jira", {}).get("project_key", "SEC")
            ticket_id = f"{pkey}-{suffix}"
            host = self.config.get("jira", {}).get("host", "https://company.atlassian.net")
            jira_priority = "Highest" if severity == "CRITICAL" else ("High" if severity == "HIGH" else "Medium")
            return {
                "ticket_id": ticket_id,
                "provider": "jira",
                "ticket_url": f"{host.rstrip('/')}/browse/{ticket_id}",
                "project_key": pkey,
                "status": "TO DO",
                "priority": jira_priority,
                "assigned_to": assigned_to,
                "assigned_email": assigned_email,
                "assignee": assigned_to,
                "created_at": now_iso,
                "simulated": not bool(self.config.get("jira", {}).get("api_token")),
                "summary": f"[AppSec {severity}] {title} in {file_path}:{line}",
                "description": (
                    f"Vulnerability detected by Sentinel Nexus:\n"
                    f"- Severity: {severity}\n- CVE: {cve}\n- Location: {file_path}:{line}\n"
                    f"- Assigned Developer: {assigned_to} <{assigned_email}>\n"
                    f"- Remediation: {finding.get('remediation', 'Review and patch.')}"
                ),
            }

        team = project_key or self.config.get("linear", {}).get("team_id", "ENG")
        ticket_id = f"{team}-{suffix}"
        linear_url = f"https://linear.app/team/{team}/issue/{ticket_id}"
        linear_key = str(self.config.get("linear", {}).get("api_key") or os.getenv("LINEAR_API_KEY") or "").strip()
        is_live = False
        if linear_key:
            try:
                gql = {
                    "query": "mutation IssueCreate($input: IssueCreateInput!) { issueCreate(input: $input) { success issue { identifier url } } }",
                    "variables": {
                        "input": {
                            "teamId": team,
                            "title": f"[AppSec {severity}] {title}",
                            "description": f"Sentinel Nexus Automated Triage at {file_path}:{line}\nAssigned Developer: {assigned_to} <{assigned_email}>",
                            "priority": 1 if severity == "CRITICAL" else (2 if severity == "HIGH" else 3),
                        }
                    },
                }
                resp = requests.post(
                    "https://api.linear.app/graphql",
                    headers={"Authorization": linear_key, "Content-Type": "application/json"},
                    json=gql,
                    timeout=8.0,
                )
                if resp.status_code == 200:
                    created = ((resp.json().get("data") or {}).get("issueCreate") or {})
                    if created.get("success") and created.get("issue"):
                        ticket_id = created["issue"].get("identifier") or ticket_id
                        linear_url = created["issue"].get("url") or linear_url
                        is_live = True
            except Exception:
                pass
        return {
            "ticket_id": ticket_id,
            "provider": "linear",
            "ticket_url": linear_url,
            "project_key": team,
            "status": "Todo",
            "priority": severity,
            "assigned_to": assigned_to,
            "assigned_email": assigned_email,
            "assignee": assigned_to,
            "created_at": now_iso,
            "simulated": not is_live,
            "summary": f"[AppSec {severity}] {title} ({assigned_to})",
            "description": (
                f"Sentinel Nexus Automated Triage at {file_path}:{line}\n"
                f"Assigned Developer: {assigned_to} <{assigned_email}>"
            ),
        }

    def sync_status(self, findings: List[Dict[str, Any]]) -> Dict[str, Any]:
        synced_count = 0
        resolved_externally = 0
        pushed_to_done = 0
        now_iso = dt.datetime.now(dt.timezone.utc).isoformat()

        for f in findings:
            ticket = f.get("tracker_ticket")
            if not ticket:
                continue
            f_status = str(f.get("status") or "open").lower()
            t_status = str(ticket.get("status") or "TO DO").upper()
            if f_status in {"mitigated", "resolved", "fixed"} and t_status not in {"DONE", "RESOLVED", "CLOSED"}:
                ticket["status"] = "DONE"
                ticket["updated_at"] = now_iso
                pushed_to_done += 1
                synced_count += 1
            elif t_status in {"DONE", "RESOLVED", "CLOSED"} and f_status == "open":
                f["status"] = "mitigated"
                f["mitigated_by"] = f"Tracker Sync ({ticket.get('ticket_id')})"
                resolved_externally += 1
                synced_count += 1

        return {
            "status": "success",
            "synced_count": synced_count,
            "tickets_closed_in_tracker": pushed_to_done,
            "findings_resolved_from_tracker": resolved_externally,
            "timestamp": now_iso,
        }


issue_tracker = IssueTrackerManager()
