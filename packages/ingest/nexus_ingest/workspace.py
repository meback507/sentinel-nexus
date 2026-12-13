"""Workspace safety guards, language detection, and size/symlink enforcement."""

from __future__ import annotations

import ast
import os
import re
from collections import deque
from dataclasses import dataclass
from pathlib import Path

LANGUAGE_EXTENSIONS: dict[str, str] = {
    ".py": "python",
    ".js": "javascript",
    ".jsx": "javascript",
    ".ts": "typescript",
    ".tsx": "typescript",
    ".java": "java",
    ".go": "go",
    ".c": "c",
    ".h": "c",
    ".cpp": "cpp",
    ".hpp": "cpp",
    ".cc": "cpp",
    ".cxx": "cpp",
    ".php": "php",
    ".rb": "ruby",
    ".sh": "shell",
    ".bash": "shell",
    ".tf": "terraform",
    ".yaml": "yaml",
    ".yml": "yaml",
    ".json": "json",
}

SKIP_DIRS = {
    ".git",
    "node_modules",
    "vendor",
    "__pycache__",
    ".venv",
    "venv",
    "dist",
    "build",
    ".next",
    ".sentinel",
    ".vscode",
}


@dataclass(frozen=True)
class WorkspaceLimits:
    max_repo_mb: int = 500
    max_files: int = 10000
    max_file_mb: int = 5


def validate_no_escaping_symlinks(workspace_root: str) -> list[str]:
    """Rejects symlinks resolving outside workspace_root (Spec Section 14.3)."""
    root_real = Path(workspace_root).resolve()
    escaping: list[str] = []
    for current_root, dirs, files in os.walk(root_real, followlinks=False):
        for name in dirs + files:
            candidate = Path(current_root) / name
            if candidate.is_symlink():
                try:
                    resolved = candidate.resolve(strict=False)
                    resolved.relative_to(root_real)
                except Exception:
                    escaping.append(str(candidate))
    if escaping:
        raise ValueError(f"Escaping symlinks rejected inside workspace: {escaping[:5]}")
    return escaping


def sanitize_workspace(workspace_root: str, limits: WorkspaceLimits | None = None) -> dict[str, int]:
    """Validates symlinks, total byte size, and file count limits before scanning."""
    limits = limits or WorkspaceLimits()
    validate_no_escaping_symlinks(workspace_root)

    total_bytes = 0
    file_count = 0
    max_repo_bytes = limits.max_repo_mb * 1024 * 1024
    max_file_bytes = limits.max_file_mb * 1024 * 1024

    for current_root, dirs, files in os.walk(workspace_root, followlinks=False):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
        for fname in files:
            file_count += 1
            if file_count > limits.max_files:
                raise ValueError(f"Repository exceeds max file limit ({limits.max_files}).")
            fpath = os.path.join(current_root, fname)
            try:
                sz = os.path.getsize(fpath)
            except OSError:
                sz = 0
            if sz > max_file_bytes:
                continue
            total_bytes += sz
            if total_bytes > max_repo_bytes:
                raise ValueError(f"Repository exceeds max size limit ({limits.max_repo_mb} MB).")

    return {"file_count": file_count, "total_bytes": total_bytes}


def detect_languages(workspace_root: str) -> set[str]:
    """Detects source languages present in workspace."""
    langs: set[str] = set()
    for current_root, dirs, files in os.walk(workspace_root, followlinks=False):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
        for fname in files:
            low = fname.lower()
            if "dockerfile" in low:
                langs.add("dockerfile")
                continue
            ext = os.path.splitext(low)[1]
            lang = LANGUAGE_EXTENSIONS.get(ext)
            if lang and lang not in {"yaml", "json"}:
                langs.add(lang)
    return langs


_DEF_PATTERNS = [
    re.compile(r"(?m)^(?:async\s+)?def\s+([A-Za-z_]\w*)\s*\("),
    re.compile(r"(?m)^class\s+([A-Za-z_]\w*)"),
    re.compile(r"(?m)(?:export\s+)?(?:async\s+)?function\s+([A-Za-z_]\w*)\s*\("),
    re.compile(r"(?m)(?:public|private|protected|static)\s+[\w<>\[\]]+\s+([A-Za-z_]\w*)\s*\("),
    re.compile(r"(?m)^func\s+(?:\([^)]+\)\s+)?([A-Za-z_]\w*)\s*\("),
]
_IDENT_CALL_RX = re.compile(r"\b([A-Za-z_]\w*)\s*\(")


def expand_incremental_scope(workspace_root: str, changed_files: list[str], depth: int = 2) -> list[str]:
    """Expand changed files up to caller/callee depth-N neighbor files using lightweight symbol graph."""
    normalized_changed = [f.replace("\\", "/").lstrip("./") for f in changed_files if f and f.strip()]
    if not normalized_changed:
        return []

    root_path = Path(workspace_root)
    if not root_path.is_dir():
        return normalized_changed

    file_defs: dict[str, set[str]] = {}
    file_calls: dict[str, set[str]] = {}
    symbol_to_files: dict[str, set[str]] = {}

    for cur_root, dirs, files in os.walk(root_path, followlinks=False):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
        for fname in files:
            ext = os.path.splitext(fname)[1].lower()
            if ext not in {".py", ".js", ".jsx", ".ts", ".tsx", ".java", ".go"}:
                continue
            full = Path(cur_root) / fname
            rel = full.relative_to(root_path).as_posix()
            try:
                text = full.read_text(encoding="utf-8", errors="ignore")
            except Exception:
                continue
            defs: set[str] = set()
            if ext == ".py":
                try:
                    tree = ast.parse(text)
                    for n in ast.walk(tree):
                        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                            defs.add(n.name)
                except SyntaxError:
                    pass
            if not defs:
                for rx in _DEF_PATTERNS:
                    defs.update(rx.findall(text))
            calls = {c for c in _IDENT_CALL_RX.findall(text) if len(c) > 2} - defs
            file_defs[rel] = defs
            file_calls[rel] = calls
            for sym in defs:
                symbol_to_files.setdefault(sym, set()).add(rel)

    # Bidirectional adjacency: caller <-> callee
    adj: dict[str, set[str]] = {f: set() for f in file_defs}
    for caller_file, called_syms in file_calls.items():
        for sym in called_syms:
            for target_file in symbol_to_files.get(sym, ()):
                if target_file != caller_file:
                    adj.setdefault(caller_file, set()).add(target_file)
                    adj.setdefault(target_file, set()).add(caller_file)

    visited = set(normalized_changed)
    queue: deque[tuple[str, int]] = deque((f, 0) for f in normalized_changed)
    while queue:
        cur, dist = queue.popleft()
        if dist >= depth:
            continue
        for nb in adj.get(cur, ()):
            if nb not in visited:
                visited.add(nb)
                queue.append((nb, dist + 1))

    return sorted(visited)


def detect_material_changes(previous_findings: list[dict], current_findings: list[dict]) -> dict[str, object]:
    """Compare previous vs current scan fingerprints to identify material risk changes."""
    prev_map = {str(f.get("fingerprint") or f.get("id")): f for f in previous_findings if f.get("fingerprint") or f.get("id")}
    cur_map = {str(f.get("fingerprint") or f.get("id")): f for f in current_findings if f.get("fingerprint") or f.get("id")}

    new_fps = sorted(set(cur_map.keys()) - set(prev_map.keys()))
    resolved_fps = sorted(set(prev_map.keys()) - set(cur_map.keys()))
    new_high_or_crit = [
        fp for fp in new_fps
        if str(cur_map[fp].get("severity") or "").upper() in {"CRITICAL", "HIGH"}
        and str(cur_map[fp].get("status") or "open").lower() == "open"
    ]
    return {
        "has_baseline": bool(prev_map),
        "new_count": len(new_fps),
        "resolved_count": len(resolved_fps),
        "new_critical_high_count": len(new_high_or_crit),
        "new_fingerprints": new_fps[:50],
        "resolved_fingerprints": resolved_fps[:50],
        "material_change": bool(new_high_or_crit),
    }
