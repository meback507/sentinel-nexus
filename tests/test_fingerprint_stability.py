"""Verify AST/token fingerprint stability across line shifts, comments, and identifiers."""

from __future__ import annotations

import tempfile
from nexus_db.sqlite_store import SentinelDB
from nexus_parse.fingerprint import compute_finding_fingerprint


def test_fingerprint_invariant_across_line_shifts_and_comments():
    code_v1 = (
        "def run_query(cursor, user_id):\n"
        "    return cursor.execute(f'SELECT * FROM users WHERE id = {user_id}')\n"
    )
    code_v2 = (
        "# Added security banner\n"
        "# Extra whitespace below\n\n\n"
        "def run_query(cursor, account_ref):\n"
        "    # Inline comment\n"
        "    return cursor.execute(f'SELECT * FROM users WHERE id = {account_ref}')\n"
    )
    fp1 = compute_finding_fingerprint(
        project_id="proj-1",
        rule_id="PY-SQLI-001",
        file_path="src/db/queries.py",
        language="python",
        code_content=code_v1,
        line_start=2,
        line_end=2,
        sink_symbol="cursor.execute",
    )
    fp2 = compute_finding_fingerprint(
        project_id="proj-1",
        rule_id="PY-SQLI-001",
        file_path="src/db/queries.py",
        language="python",
        code_content=code_v2,
        line_start=7,
        line_end=7,
        sink_symbol="cursor.execute",
    )
    assert fp1 == fp2


def test_fingerprint_separates_distinct_projects_and_files():
    fp_a = compute_finding_fingerprint(
        project_id="proj-a",
        rule_id="PY-SQLI-001",
        file_path="app.py",
        snippet="cursor.execute(q)",
    )
    fp_b = compute_finding_fingerprint(
        project_id="proj-b",
        rule_id="PY-SQLI-001",
        file_path="app.py",
        snippet="cursor.execute(q)",
    )
    fp_c = compute_finding_fingerprint(
        project_id="proj-a",
        rule_id="PY-SQLI-001",
        file_path="other.py",
        snippet="cursor.execute(q)",
    )
    assert fp_a != fp_b
    assert fp_a != fp_c


def test_db_preserves_triage_status_and_jira_key_across_rescan():
    with tempfile.TemporaryDirectory() as tmpdir:
        store = SentinelDB(db_path=f"{tmpdir}/fp_persist.db")
        proj = store.create_project("fp-app", "", "", "main", "", "tester")
        s1 = store.create_scan(proj["id"], "fp-app", "full")
        base_finding = {
            "rule_id": "PY-SQLI-001",
            "type": "sast",
            "title": "SQLi",
            "severity": "HIGH",
            "language": "python",
            "file_path": "api.py",
            "line_start": 10,
            "code_snippet": "cursor.execute(f'SELECT {x}')",
        }
        store.update_scan_results(s1, proj["id"], [dict(base_finding)])
        rows1 = store.list_findings(project_id=proj["id"])
        assert len(rows1) == 1
        fid1 = rows1[0]["id"]
        store.update_finding_status(fid1, "false_positive", ticket_key="SEC-42", platform="jira")

        # Rescan with same finding shifted down to line 25 -> must keep fid1, status, and jira_key
        s2 = store.create_scan(proj["id"], "fp-app", "full")
        shifted = dict(base_finding)
        shifted["line_start"] = 25
        store.update_scan_results(s2, proj["id"], [shifted])
        rows2 = store.list_findings(project_id=proj["id"])
        assert len(rows2) == 1
        assert rows2[0]["id"] == fid1
        assert rows2[0]["status"] == "false_positive"
        assert rows2[0]["jira_key"] == "SEC-42"
