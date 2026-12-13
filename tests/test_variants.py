"""Verify 3-tier Code Variant Discovery (T1/T2/T3) and automatic Rule Induction."""

from __future__ import annotations

import os
import tempfile

from nexus_core.models import Finding, LLMPolicy, ScanContext, Severity, SliceLine, CodeSlice
from nexus_variants.engine import NexusVariantEngine
from nexus_variants.rule_induction import induce_rule_from_finding


def test_variant_engine_finds_renamed_and_sanitized_distinction():
    with tempfile.TemporaryDirectory() as tmpdir:
        src_path = os.path.join(tmpdir, "handlers.py")
        with open(src_path, "w", encoding="utf-8") as f:
            f.write(
                """
def fetch_invoice(db_cursor, request_param):
    sql = f"SELECT * FROM invoices WHERE id = '{request_param}'"
    return db_cursor.execute(sql)

def fetch_order_variant(conn_cur, order_key):
    stmt = f"SELECT * FROM orders WHERE key = '{order_key}'"
    return conn_cur.execute(stmt)

def fetch_safe_escaped(conn_cur, item_id):
    clean = sanitize(item_id)
    return conn_cur.execute("SELECT * FROM items WHERE id = ?", (clean,))
"""
            )

        engine = NexusVariantEngine()
        count = engine.index_workspace("proj-var", tmpdir)
        assert count >= 3

        seed = Finding(
            id="f-seed-1",
            project_id="proj-var",
            scan_id="scan-1",
            engine="sast.rules",
            rule_id="PY-SQLI-001",
            cwe="CWE-89",
            title="SQL Injection in fetch_invoice",
            severity=Severity.CRITICAL,
            language="python",
            file_path="handlers.py",
            line_start=2,
            line_end=4,
            code_snippet=(
                "def fetch_invoice(db_cursor, request_param):\n"
                '    sql = f"SELECT * FROM invoices WHERE id = \'{request_param}\'"\n'
                "    return db_cursor.execute(sql)\n"
            ),
        )
        engine.index(seed, confirmed=True)
        ctx = ScanContext(
            scan_id="scan-1",
            project_id="proj-var",
            workspace_path=tmpdir,
            languages={"python"},
            llm_policy=LLMPolicy.NONE,
        )
        matches = engine.find_variants(seed, ctx)
        matched_symbols = {m.candidate_symbol for m in matches}
        assert "fetch_order_variant" in matched_symbols


def test_rule_induction_produces_validated_rule():
    finding = Finding(
        id="f-ind-1",
        project_id="proj-var",
        scan_id="scan-1",
        engine="sast.rules",
        rule_id="PY-CMDI-001",
        cwe="CWE-78",
        title="Command injection via subprocess shell=True",
        severity=Severity.HIGH,
        language="python",
        file_path="runner.py",
        line_start=4,
        line_end=4,
        code_snippet="subprocess.run(cmd, shell=True)",
    )
    cslice = CodeSlice(
        file_path="runner.py",
        start_line=4,
        end_line=4,
        lines=[SliceLine(line=4, content="subprocess.run(cmd, shell=True)", role="sink")],
    )
    proposal = induce_rule_from_finding(finding, cslice, llm_policy=LLMPolicy.NONE)
    assert proposal.rule_yaml
    assert proposal.regex
    assert proposal.validation.compiled is True
    assert proposal.validation.passed is True
