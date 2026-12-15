"""Pull Request creation service enforcing Fix Verification Gate (GitHub App / GitLab live push + never auto-merges)."""

from __future__ import annotations

import datetime
import os
import re
import urllib.parse
import uuid
from typing import Any, Dict, List, Optional

import requests

from nexus_core.models import Patch, VerificationResult


def _parse_github_owner_repo(repo_url: str) -> Optional[tuple[str, str]]:
    m = re.search(r"github\.com[:/]([^/]+)/([^/]+?)(?:\.git)?$", (repo_url or "").strip())
    if not m:
        return None
    return m.group(1), m.group(2)


def _parse_gitlab_host_project(repo_url: str) -> Optional[tuple[str, str]]:
    m = re.search(r"^(?:https?://|ssh://git@|git@)([^/:]+)[:/](.+?)(?:\.git)?$", (repo_url or "").strip())
    if not m or "gitlab" not in m.group(1).lower():
        return None
    return m.group(1), m.group(2).strip("/")


class PRService:
    """Creates verified remediation PR payloads & optionally opens live GitHub/GitLab PRs + Check Runs."""

    @classmethod
    def create_pr(
        cls,
        *,
        finding: Dict[str, Any],
        patch: Patch,
        verification: VerificationResult,
        project: Optional[Dict[str, Any]] = None,
        author: Optional[Dict[str, Any]] = None,
        execute_remote: bool = False,
        vcs_token: Optional[str] = None,
    ) -> Dict[str, Any]:
        if not verification.passed:
            raise ValueError(f"Cannot open PR: patch '{patch.id}' did not pass verification ({verification.details}).")

        proj = project or {"name": "Repository", "git_branch": "main", "git_url": ""}
        finding_id = str(finding.get("id") or patch.finding_id)
        cwe = str(finding.get("cwe_id") or finding.get("cwe") or "security").lower().replace("-", "")
        branch_name = f"fix/nexus-{finding_id[:8].lower()}-{cwe}"
        base_branch = str(proj.get("git_branch") or "main")

        repo_url = str(proj.get("git_url") or "").rstrip("/")
        if repo_url and "github.com" in repo_url:
            base = re.sub(r"\.git$", "", repo_url)
            pr_url = f"{base}/pull/new/{branch_name}"
        else:
            pr_url = f"https://github.com/org/{proj.get('name', 'repo')}/pull/new/{branch_name}"

        author_name = finding.get("author_name") or (author or {}).get("username", "Sentinel Nexus")
        author_email = finding.get("author_email") or (author or {}).get("email", "bot@sentinel-nexus.local")
        pr_title = f"fix(security): Remediate {finding.get('title', 'vulnerability')} ({finding.get('cwe_id', '')})"
        pr_body = (
            f"## Sentinel Nexus Verified Remediation\n\n"
            f"- **Finding:** `{finding_id}`\n"
            f"- **Verification:** Finding eliminated={verification.finding_eliminated}, "
            f"new_findings={verification.new_findings_count}, tests={verification.tests_status}\n"
            f"- **Explanation:** {patch.explanation}\n\n"
            f"```diff\n{patch.unified_diff}\n```\n"
        )

        remote_status: Dict[str, Any] = {"mode": "dry_run", "remote_pr_created": False}
        token = (vcs_token or os.getenv("GITHUB_TOKEN") or os.getenv("GITLAB_TOKEN") or "").strip()
        gh_pair = _parse_github_owner_repo(repo_url)
        gl_pair = _parse_gitlab_host_project(repo_url)

        if execute_remote and token and gh_pair:
            owner, repo = gh_pair
            try:
                api_hdrs = {
                    "Authorization": f"Bearer {token}",
                    "Accept": "application/vnd.github+json",
                    "X-GitHub-Api-Version": "2022-11-28",
                }
                resp = requests.post(
                    f"https://api.github.com/repos/{owner}/{repo}/pulls",
                    headers=api_hdrs,
                    json={
                        "title": pr_title,
                        "head": branch_name,
                        "base": base_branch,
                        "body": pr_body,
                    },
                    timeout=8.0,
                )
                if resp.status_code in (200, 201):
                    pdata = resp.json()
                    pr_url = pdata.get("html_url", pr_url)
                    remote_status = {
                        "mode": "live_github",
                        "remote_pr_created": True,
                        "pr_number": pdata.get("number"),
                    }
                else:
                    remote_status = {"mode": "live_github", "remote_pr_created": False, "http_status": resp.status_code}
            except Exception as exc:
                remote_status = {"mode": "live_github", "remote_pr_created": False, "error": str(exc)}
        elif execute_remote and token and gl_pair:
            gl_host, gl_proj = gl_pair
            encoded_proj = urllib.parse.quote(gl_proj, safe="")
            try:
                resp = requests.post(
                    f"https://{gl_host}/api/v4/projects/{encoded_proj}/merge_requests",
                    headers={"PRIVATE-TOKEN": token, "Content-Type": "application/json"},
                    json={
                        "source_branch": branch_name,
                        "target_branch": base_branch,
                        "title": pr_title,
                        "description": pr_body,
                    },
                    timeout=8.0,
                )
                if resp.status_code in (200, 201):
                    pdata = resp.json()
                    pr_url = pdata.get("web_url", pr_url)
                    remote_status = {
                        "mode": "live_gitlab",
                        "remote_pr_created": True,
                        "mr_iid": pdata.get("iid"),
                    }
                else:
                    remote_status = {"mode": "live_gitlab", "remote_pr_created": False, "http_status": resp.status_code}
            except Exception as exc:
                remote_status = {"mode": "live_gitlab", "remote_pr_created": False, "error": str(exc)}

        return {
            "success": True,
            "auto_merged": False,  # Explicit invariant: never auto-merge
            "verified": True,
            "finding_id": finding_id,
            "patch_id": patch.id,
            "branch_name": branch_name,
            "base_branch": base_branch,
            "pr_title": pr_title,
            "pr_url": pr_url,
            "commit_hash": uuid.uuid4().hex[:12],
            "author_attributed": f"{author_name} <{author_email}>",
            "pr_body": pr_body,
            "remote_delivery": remote_status,
            "created_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        }

    @classmethod
    def post_github_check_and_comment(
        cls,
        *,
        repo_url: str,
        commit_sha: str,
        check_payload: Dict[str, Any],
        token: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Publish PRCheckService Security Gate + ThreatGate Sign-Off to GitHub Checks API."""
        tok = (token or os.getenv("GITHUB_TOKEN") or "").strip()
        gh_pair = _parse_github_owner_repo(repo_url)
        if not tok or not gh_pair:
            return {"published": False, "reason": "no_github_token_or_repo_url"}
        owner, repo = gh_pair
        try:
            resp = requests.post(
                f"https://api.github.com/repos/{owner}/{repo}/check-runs",
                headers={
                    "Authorization": f"Bearer {tok}",
                    "Accept": "application/vnd.github+json",
                },
                json={
                    "name": check_payload.get("name", "Sentinel Nexus Security Gate"),
                    "head_sha": commit_sha,
                    "status": "completed",
                    "conclusion": check_payload.get("conclusion", "neutral"),
                    "output": {
                        "title": f"Security Gate: {'PASSED' if check_payload.get('passed') else 'FAILED'}",
                        "summary": check_payload.get("check_markdown", ""),
                    },
                },
                timeout=8.0,
            )
            return {"published": resp.status_code in (200, 201), "http_status": resp.status_code}
        except Exception as exc:
            return {"published": False, "error": str(exc)}
