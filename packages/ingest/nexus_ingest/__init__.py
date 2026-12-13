"""Hardened repository ingestion and Git attribution."""

from .git_client import GitService
from .workspace import WorkspaceLimits, detect_languages, sanitize_workspace, validate_no_escaping_symlinks

__all__ = [
    "GitService",
    "WorkspaceLimits",
    "detect_languages",
    "sanitize_workspace",
    "validate_no_escaping_symlinks",
]
