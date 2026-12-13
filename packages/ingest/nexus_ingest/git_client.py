"""Hardened Git repository cloning, blame attribution, and committer discovery.

Migrated from backend/git_service.py and hardened per Section 14.3:
- Shallow clone by default (--depth 1 --no-recurse-submodules)
- Git hooks and core.fsmonitor disabled (-c core.hooksPath=/dev/null -c core.fsmonitor=false)
- Symlink escape and repo size validation via workspace.sanitize_workspace
"""

from __future__ import annotations

import datetime
import json
import os
import re
import shutil
import subprocess
import tempfile
import urllib.request
from typing import Optional, Tuple

from .workspace import WorkspaceLimits, sanitize_workspace


class GitService:
    @staticmethod
    def mask_token(text: str, token: Optional[str]) -> str:
        """Ensures PAT credentials never leak into stdout, stderr, or error messages."""
        if not token:
            return text
        return text.replace(token, "******")

    @classmethod
    def clone_repository(
        cls,
        git_url: str,
        git_branch: str = "main",
        git_pat: Optional[str] = None,
        *,
        shallow: bool = True,
        timeout_s: int = 120,
        limits: WorkspaceLimits | None = None,
    ) -> Tuple[bool, str, Optional[str]]:
        """Safely clones a remote git repository into an isolated workspace."""
        if not git_url:
            return False, "Git repository URL is required.", None

        if os.path.exists(git_url) and os.path.isdir(git_url):
            sanitize_workspace(git_url, limits)
            return True, git_url, "local-head"

        auth_url = git_url.strip()
        if git_pat and git_pat.strip():
            pat = git_pat.strip()
            if auth_url.startswith("https://"):
                if "gitlab.com" in auth_url:
                    auth_url = auth_url.replace("https://", f"https://oauth2:{pat}@")
                elif "bitbucket.org" in auth_url:
                    auth_url = auth_url.replace("https://", f"https://x-token-auth:{pat}@")
                else:
                    auth_url = auth_url.replace("https://", f"https://{pat}@")

        temp_dir = tempfile.mkdtemp(prefix="nexus_git_")

        clone_cmd = [
            "git",
            "-c",
            "core.hooksPath=/dev/null",
            "-c",
            "core.fsmonitor=false",
            "clone",
            "--no-recurse-submodules",
            "--single-branch",
        ]
        if shallow:
            clone_cmd.extend(["--depth", "1"])
        clone_cmd.extend(["-b", git_branch, auth_url, temp_dir])

        try:
            res = subprocess.run(
                clone_cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                timeout=timeout_s,
            )

            if res.returncode != 0:
                fallback_cmd = [
                    "git",
                    "-c",
                    "core.hooksPath=/dev/null",
                    "-c",
                    "core.fsmonitor=false",
                    "clone",
                    "--no-recurse-submodules",
                ]
                if shallow:
                    fallback_cmd.extend(["--depth", "1"])
                fallback_cmd.extend([auth_url, temp_dir])
                fb_res = subprocess.run(
                    fallback_cmd,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                    timeout=timeout_s,
                )
                if fb_res.returncode != 0:
                    shutil.rmtree(temp_dir, ignore_errors=True)
                    safe_err = cls.mask_token(fb_res.stderr, git_pat)
                    return False, f"Git clone failed: {safe_err}", None

            sanitize_workspace(temp_dir, limits)

            commit_res = subprocess.run(
                ["git", "rev-parse", "HEAD"],
                cwd=temp_dir,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                timeout=10,
            )
            commit_hash = commit_res.stdout.strip() if commit_res.returncode == 0 else "HEAD"
            return True, temp_dir, commit_hash

        except subprocess.TimeoutExpired:
            shutil.rmtree(temp_dir, ignore_errors=True)
            return False, f"Git clone timed out after {timeout_s} seconds.", None
        except Exception as e:
            shutil.rmtree(temp_dir, ignore_errors=True)
            safe_err = cls.mask_token(str(e), git_pat)
            return False, f"Git operation encountered an unexpected error: {safe_err}", None

    APPSEC_PLATFORM_IDENTIFIERS = {
        "devops engineer",
        "devops@internal.net",
        "pipeline-bot@supplychain.net",
        "aegissec admin",
        "admin@aegissec.internal",
        "admin@sentinel.internal",
        "security-bot",
        "sentinel-bot",
        "appsec-bot",
        "appsec",
        "github-actions[bot]",
        "automated build sync",
        "devops",
        "platform admin",
        "appsec admin",
    }

    @classmethod
    def resolve_github_primary_email(cls, git_pat: Optional[str] = None) -> Optional[str]:
        if not git_pat:
            return None
        try:
            req = urllib.request.Request(
                "https://api.github.com/user/emails",
                headers={"Authorization": f"token {git_pat}", "User-Agent": "Sentinel-Nexus"},
            )
            with urllib.request.urlopen(req, timeout=3) as resp:
                emails = json.loads(resp.read().decode())
                if isinstance(emails, list):
                    for e in emails:
                        if e.get("primary") and e.get("verified"):
                            return e.get("email")
                    if emails and "email" in emails[0]:
                        return emails[0]["email"]
        except Exception:
            pass
        return None

    @classmethod
    def _is_platform_or_bot(cls, name: str, email: str) -> bool:
        n_low = (name or "").strip().lower()
        e_low = (email or "").strip().lower()
        return (
            n_low in cls.APPSEC_PLATFORM_IDENTIFIERS
            or e_low in cls.APPSEC_PLATFORM_IDENTIFIERS
            or "[bot]" in n_low
            or "[bot]" in e_low
        )

    @classmethod
    def get_repo_committer(cls, repo_dir: str = ".", git_pat: Optional[str] = None) -> dict:
        fallback = {
            "author_name": "Developer",
            "author_email": "",
            "commit_hash": "HEAD",
            "commit_date": datetime.datetime.now().strftime("%Y-%m-%d"),
            "commit_message": "Repository commit",
        }
        try:
            subprocess.run(["git", "config", "--global", "--add", "safe.directory", "*"], capture_output=True, timeout=2)
        except Exception:
            pass

        search_dirs = [os.path.abspath(repo_dir or ".")]
        parent = os.path.dirname(search_dirs[0])
        if parent not in search_dirs:
            search_dirs.append(parent)
        search_dirs.append(os.getcwd())

        for d in search_dirs:
            if not os.path.isdir(d):
                continue
            try:
                log_res = subprocess.run(
                    ["git", "log", "-n", "10", "--format=%an|%ae|%h|%ad|%s", "--date=short"],
                    cwd=d,
                    capture_output=True,
                    text=True,
                    timeout=3,
                )
                if log_res.returncode == 0 and log_res.stdout.strip():
                    for line in log_res.stdout.strip().splitlines():
                        parts = line.split("|", 4)
                        if len(parts) >= 2:
                            name, email = parts[0].strip(), parts[1].strip()
                            if not cls._is_platform_or_bot(name, email):
                                c_hash = parts[2].strip() if len(parts) > 2 else "HEAD"
                                c_date = parts[3].strip() if len(parts) > 3 else fallback["commit_date"]
                                c_msg = parts[4].strip() if len(parts) > 4 else fallback["commit_message"]
                                if not email or "noreply" in email.lower():
                                    resolved = cls.resolve_github_primary_email(git_pat)
                                    if resolved:
                                        email = resolved
                                return {
                                    "author_name": name or "Developer",
                                    "author_email": email,
                                    "commit_hash": c_hash,
                                    "commit_date": c_date,
                                    "commit_message": c_msg,
                                }
            except Exception:
                continue

        # Fallback to git config user.name / user.email
        try:
            u_name = subprocess.run(["git", "config", "user.name"], capture_output=True, text=True, timeout=2).stdout.strip()
            u_email = subprocess.run(["git", "config", "user.email"], capture_output=True, text=True, timeout=2).stdout.strip()
            if u_name and not cls._is_platform_or_bot(u_name, u_email):
                fallback["author_name"] = u_name
                fallback["author_email"] = u_email
        except Exception:
            pass
        return fallback

    @classmethod
    def get_line_blame(cls, repo_dir: str, rel_file_path: str, line_no: int = 1) -> dict:
        committer = cls.get_repo_committer(repo_dir or ".")
        if not repo_dir or not os.path.isdir(repo_dir) or not rel_file_path or "://" in rel_file_path:
            return committer

        clean_rel = rel_file_path.replace("\\", "/").lstrip("/")
        abs_file = os.path.join(repo_dir, clean_rel)
        if not os.path.isfile(abs_file):
            return committer

        try:
            with open(abs_file, "r", encoding="utf-8", errors="ignore") as f:
                total_lines = max(1, sum(1 for _ in f))
        except Exception:
            total_lines = max(1, line_no)

        clamped_line = max(1, min(int(line_no or 1), total_lines))

        try:
            res = subprocess.run(
                ["git", "blame", "-w", "--porcelain", "-L", f"{clamped_line},{clamped_line}", clean_rel],
                cwd=repo_dir,
                capture_output=True,
                text=True,
                timeout=3,
            )
            if res.returncode == 0 and res.stdout:
                lines = res.stdout.splitlines()
                commit_hash = lines[0].split()[0][:12] if lines else "HEAD"
                author = ""
                email = ""
                summary = ""
                author_time = None
                for ln in lines:
                    if ln.startswith("author "):
                        author = ln[len("author "):].strip()
                    elif ln.startswith("author-mail "):
                        email = ln[len("author-mail "):].strip().strip("<>")
                    elif ln.startswith("summary "):
                        summary = ln[len("summary "):].strip()
                    elif ln.startswith("author-time "):
                        try:
                            author_time = datetime.datetime.fromtimestamp(int(ln.split()[1])).strftime("%Y-%m-%d")
                        except Exception:
                            pass
                if author and not cls._is_platform_or_bot(author, email) and author != "Not Committed Yet":
                    return {
                        "author_name": author,
                        "author_email": email,
                        "commit_hash": commit_hash,
                        "commit_date": author_time or committer["commit_date"],
                        "commit_message": summary or committer["commit_message"],
                    }
        except Exception:
            pass
        return committer

    @classmethod
    def get_changed_files_diff(
        cls,
        repo_dir: str,
        base_sha: str,
        head_sha: str = "HEAD",
        *,
        timeout_s: int = 10,
    ) -> list[str]:
        """Return repository-relative POSIX paths changed between base_sha and head_sha."""
        if not repo_dir or not os.path.isdir(repo_dir) or not base_sha:
            return []
        try:
            res = subprocess.run(
                [
                    "git",
                    "-c",
                    "core.hooksPath=/dev/null",
                    "-c",
                    "core.fsmonitor=false",
                    "diff",
                    "--name-only",
                    f"{base_sha}..{head_sha}",
                ],
                cwd=repo_dir,
                capture_output=True,
                text=True,
                timeout=timeout_s,
            )
            if res.returncode == 0:
                return [ln.strip().replace("\\", "/") for ln in res.stdout.splitlines() if ln.strip()]
        except Exception:
            pass
        return []

    @classmethod
    def cleanup_workspace(cls, workspace_path: str) -> None:
        if not workspace_path:
            return
        norm = os.path.abspath(workspace_path)
        tmp = os.path.abspath(tempfile.gettempdir())
        if norm.startswith(tmp) and ("nexus_git_" in norm or "aegis_git_" in norm or "sentinel_demo_" in norm):
            shutil.rmtree(norm, ignore_errors=True)
