"""AI Package Hallucination & Slopsquatting Verifier (PyPI / npm typosquat + registry existence check)."""

from __future__ import annotations

import os
import re
from typing import Any, Dict, List

import requests

POPULAR_PYPI_PACKAGES = {
    "requests", "fastapi", "flask", "django", "uvicorn", "pydantic", "sqlalchemy",
    "numpy", "pandas", "scipy", "pytest", "ruff", "cryptography", "pyyaml", "httpx",
    "aiohttp", "celery", "redis", "alembic", "typer", "rich", "click", "jinja2",
    "boto3", "openai", "anthropic", "google-genai", "langchain", "tiktoken",
}

POPULAR_NPM_PACKAGES = {
    "react", "next", "express", "axios", "lodash", "typescript", "tailwindcss",
    "zod", "prisma", "lucide-react", "vitest", "jest", "eslint", "dotenv", "cors",
    "helmet", "jsonwebtoken", "bcryptjs", "uuid", "commander", "chalk", "openai",
}

# Known suspicious / frequently AI-hallucinated or high-risk naming patterns
_SUSPICIOUS_TOKENS = (
    "unofficial", "wrapper-free", "auto-fix", "hack-", "pwn", "stealer",
    "eval-helper", "openai-free", "gpt-cracked",
)


def _edit_distance(a: str, b: str) -> int:
    if a == b:
        return 0
    if len(a) < len(b):
        a, b = b, a
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, start=1):
        cur = [i]
        for j, cb in enumerate(b, start=1):
            cost = 0 if ca == cb else 1
            cur.append(min(cur[-1] + 1, prev[j] + 1, prev[j - 1] + cost))
        prev = cur
    return prev[-1]


def check_packages_for_hallucination(
    packages: List[str],
    *,
    ecosystem: str = "pypi",
    verify_live: bool = False,
) -> Dict[str, Any]:
    """Evaluate package names for typosquatting, suspicious slopsquatting patterns, and missing registries."""
    eco = (ecosystem or "pypi").strip().lower()
    popular = POPULAR_NPM_PACKAGES if eco in {"npm", "node", "javascript", "typescript"} else POPULAR_PYPI_PACKAGES
    results: List[Dict[str, Any]] = []
    flagged = 0

    for raw in packages:
        pkg = re.split(r"[=<>!~@\s\[]", (raw or "").strip())[0].lower()
        if not pkg:
            continue

        status = "verified_known" if pkg in popular else "unknown"
        reasons: List[str] = []
        typosquat_of: str | None = None

        if any(tok in pkg for tok in _SUSPICIOUS_TOKENS):
            status = "high_risk_hallucination_pattern"
            reasons.append("Package matches high-risk AI-hallucinated/untrusted naming pattern.")

        if pkg not in popular:
            best_match = None
            best_dist = 99
            for known in popular:
                if abs(len(pkg) - len(known)) > 2:
                    continue
                d = _edit_distance(pkg, known)
                if 1 <= d <= 2 and d < best_dist:
                    best_dist = d
                    best_match = known
            if best_match:
                typosquat_of = best_match
                status = "suspected_typosquat_or_slopsquat"
                reasons.append(f"Edit distance {best_dist} from trusted package '{best_match}' (slopsquatting risk).")

        live_exists: bool | None = None
        if verify_live and not os.getenv("NEXUS_OFFLINE_MODE"):
            try:
                if eco in {"npm", "node", "javascript", "typescript"}:
                    r = requests.get(f"https://registry.npmjs.org/{pkg}", timeout=3.0)
                else:
                    r = requests.get(f"https://pypi.org/pypi/{pkg}/json", timeout=3.0)
                live_exists = r.status_code == 200
                if r.status_code == 404:
                    status = "nonexistent_hallucinated_package"
                    reasons.append(f"Package '{pkg}' returned HTTP 404 on {eco} registry (hallucinated dependency).")
            except Exception:
                live_exists = None

        is_risky = status in {
            "nonexistent_hallucinated_package",
            "suspected_typosquat_or_slopsquat",
            "high_risk_hallucination_pattern",
        }
        if is_risky:
            flagged += 1

        results.append({
            "package": pkg,
            "ecosystem": eco,
            "status": status,
            "risky": is_risky,
            "typosquat_of": typosquat_of,
            "live_registry_exists": live_exists,
            "reasons": reasons or (["Recognized ecosystem package."] if status == "verified_known" else ["Package unverified locally; enable live registry check or pin digest."]),
        })

    return {
        "ecosystem": eco,
        "checked_count": len(results),
        "flagged_count": flagged,
        "safe_to_install": flagged == 0,
        "packages": results,
    }
