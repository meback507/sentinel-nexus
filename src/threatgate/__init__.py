"""Legacy ThreatGate package namespace bootstrapping Sentinel Nexus paths."""

from __future__ import annotations

import os
import sys

_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
for _rel in (
    "packages/core",
    "packages/detectors",
    "packages/rules",
    "packages/reports",
    "packages/risk",
    "packages/ingest",
    "packages/parse",
    "packages/llm",
    "apps/cli",
):
    _cand = os.path.join(_ROOT, _rel)
    if os.path.isdir(_cand) and _cand not in sys.path:
        sys.path.insert(0, _cand)
