"""Legacy `backend` package compatibility namespace bootstrapping Sentinel Nexus monorepo paths."""

from __future__ import annotations

import os
import sys

_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
for _rel in (
    "packages/core",
    "packages/db",
    "packages/ingest",
    "packages/parse",
    "packages/detectors",
    "packages/rules",
    "packages/variants",
    "packages/ml",
    "packages/llm",
    "packages/risk",
    "packages/fix",
    "packages/integrations",
    "packages/reports",
    "apps/api",
    "apps/worker",
    "apps/cli",
):
    _cand = os.path.join(_ROOT, _rel)
    if os.path.isdir(_cand) and _cand not in sys.path:
        sys.path.insert(0, _cand)
