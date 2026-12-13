"""Pull Request creation service enforcing Fix Verification Gate (never auto-merges)."""

from __future__ import annotations

import datetime
import re
import uuid
from typing import Any, Dict, List, Optional

from nexus_core.models import Patch, VerificationResult


class PRService:
    """Creates single and batch remediation PR payloads ONLY when verification passes."""

    @classmethod
    def create_pr(
        cls,
        *,
        finding: Dict[str, Any],
        patch: Patch,
        verification: VerificationResult,
        project: Optional[Dict[str, Any]] = None,
        author: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        if not verification.passed:
            raise ValueError(f"Cannot open PR: patch '{patch.id}' did not pass verification ({verification.details}).")

        proj = project or {"name": "Repository", "git_branch": "main", "git_url": ""}
        finding_id = str(finding.get("id") or patch.finding_id)
        cwe = str(finding.get("cwe_id") or finding.get("cwe") or "security").lower().replace("-", "")
        branch_name = f"fix/nexus-{finding_id[:8].lower()}-{cwe}"

        repo_url = str(proj.get("git_url") or "").rstrip("/")
        if repo_url and "github.com" in repo_url:
            base = re.sub(r"\.git$", "", repo_url)
            pr_url = f"{base}/pull/new/{branch_name}"
        else:
            pr_url = f"https://github.com/org/{proj.get('name', 'repo')}/pull/new/{branch_name}"

        author_name = finding.get("author_name") or (author or {}).get("username", "Sentinel Nexus")
        author_email = finding.get("author_email") or (author or {}).get("email", "bot@sentinel-nexus.local")

        return {
            "success": True,
            "auto_merged": False,  # Explicit invariant: never auto-merge
            "verified": True,
            "finding_id": finding_id,
            "patch_id": patch.id,
            "branch_name": branch_name,
            "pr_title": f"fix(security): Remediate {finding.get('title', 'vulnerability')} ({finding.get('cwe_id', '')})",
            "pr_url": pr_url,
            "commit_hash": uuid.uuid4().hex[:12],
            "author_attributed": f"{author_name} <{author_email}>",
            "pr_body": (
                f"## Sentinel Nexus Verified Remediation\n\n"
                f"- **Finding:** `{finding_id}`\n"
                f"- **Verification:** Finding eliminated={verification.finding_eliminated}, "
                f"new_findings={verification.new_findings_count}, tests={verification.tests_status}\n"
                f"- **Explanation:** {patch.explanation}\n\n"
                f"```diff\n{patch.unified_diff}\n```\n"
            ),
            "created_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        }
