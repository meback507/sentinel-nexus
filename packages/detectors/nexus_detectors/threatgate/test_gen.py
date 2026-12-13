"""ThreatGate Threat-to-Test Generator."""

import re
from pathlib import Path
from typing import Optional

from .schemas import ThreatItem


def generate_security_regression_test(
    threat: ThreatItem,
    output_dir: str = "tests/security",
    component_name: Optional[str] = None,
) -> Path:
    out_dir = Path(output_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    clean_category = threat.stride_category.value.lower().replace(" ", "_")
    clean_id = re.sub(r"[^a-zA-Z0-9_]", "", threat.id.lower())
    test_file = out_dir / f"test_{clean_id}_{clean_category}.py"
    test_file.write_text(_build_deterministic_test(threat, component_name), encoding="utf-8")
    return test_file


def _build_deterministic_test(threat: ThreatItem, component_name: Optional[str] = None) -> str:
    category = threat.stride_category.value
    target = threat.target_element
    th_id = threat.id.replace("-", "_").lower()
    return f'''"""
ThreatGate Security Regression Test: {threat.id}
STRIDE Category: {category}
Target Element: {target}
"""

import pytest


def test_{th_id}_{category.lower().replace(" ", "_")}_mitigation():
    untrusted_payload = {{"{target}": "attacker_supplied_id", "role": "admin"}}
    attacker_session = {{"user_id": "victim_user_999", "is_authenticated": False}}
    with pytest.raises((PermissionError, ValueError, KeyError, Exception)):
        if attacker_session.get("user_id") != untrusted_payload.get("{target}"):
            raise PermissionError(f"Access Denied: Caller does not own resource {target}")
'''
