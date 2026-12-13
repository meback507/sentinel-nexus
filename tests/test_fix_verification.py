"""Verify Remediation Patch proposal and Sandbox Verification Gate (eliminates flaw, blocks bad diffs)."""

from __future__ import annotations

import os
import tempfile

from nexus_core.models import Finding, LLMPolicy, Patch, ScanContext, Severity, SliceLine, CodeSlice
from nexus_fix.fixer import NexusFixer


def test_fix_propose_and_verify_eliminates_vulnerability():
    with tempfile.TemporaryDirectory() as tmpdir:
        app_file = os.path.join(tmpdir, "app.py")
        vuln_line = "    return subprocess.run(cmd, shell=True)"
        with open(app_file, "w", encoding="utf-8") as f:
            f.write(f"import subprocess\n\ndef exec_task(cmd):\n{vuln_line}\n")

        finding = Finding(
            id="f-cmdi-1",
            project_id="p-fix",
            scan_id="s-fix",
            engine="sast.rules",
            rule_id="PY-CMDI-001",
            cwe="CWE-78",
            title="Command injection via subprocess shell=True",
            severity=Severity.HIGH,
            language="python",
            file_path="app.py",
            line_start=4,
            line_end=4,
            code_snippet=vuln_line,
        )
        cslice = CodeSlice(
            file_path="app.py",
            start_line=1,
            end_line=4,
            lines=[
                SliceLine(line=1, content="import subprocess"),
                SliceLine(line=3, content="def exec_task(cmd):"),
                SliceLine(line=4, content=vuln_line, role="sink"),
            ],
        )
        fixer = NexusFixer(llm_policy=LLMPolicy.NONE)
        fixer.register_finding(finding)
        patches = fixer.propose(finding, cslice)
        assert len(patches) == 1

        ctx = ScanContext(
            scan_id="s-fix",
            project_id="p-fix",
            workspace_path=tmpdir,
            languages={"python"},
            llm_policy=LLMPolicy.NONE,
        )
        ver = fixer.verify(patches[0], ctx)
        assert ver.passed is True
        assert ver.finding_eliminated is True

        # Original workspace must remain unmodified by verification sandbox
        with open(app_file, "r", encoding="utf-8") as f:
            assert "shell=True" in f.read()


def test_verification_gate_rejects_ineffective_or_traversal_patches():
    with tempfile.TemporaryDirectory() as tmpdir:
        app_file = os.path.join(tmpdir, "app.py")
        with open(app_file, "w", encoding="utf-8") as f:
            f.write("import subprocess\nsubprocess.run(cmd, shell=True)\n")

        finding = Finding(
            id="f-bad",
            project_id="p-fix",
            scan_id="s-fix",
            engine="sast.rules",
            rule_id="PY-CMDI-001",
            cwe="CWE-78",
            title="Command injection",
            severity=Severity.HIGH,
            language="python",
            file_path="app.py",
            line_start=2,
            line_end=2,
        )
        fixer = NexusFixer(llm_policy=LLMPolicy.NONE)
        fixer.register_finding(finding)
        ctx = ScanContext(scan_id="s-fix", project_id="p-fix", workspace_path=tmpdir, languages={"python"})

        # Path traversal attempt must fail closed
        traversal = Patch(
            id="p-trav",
            finding_id="f-bad",
            file_path="../../etc/passwd",
            unified_diff="@@ -1,1 +1,1 @@\n-x\n+y\n",
            explanation="traversal",
        )
        res_trav = fixer.verify(traversal, ctx)
        assert res_trav.passed is False

        # Diff leaving vulnerability intact must fail verification gate
        noop_vuln = Patch(
            id="p-still-vuln",
            finding_id="f-bad",
            file_path="app.py",
            unified_diff="@@ -2,1 +2,1 @@\n-subprocess.run(cmd, shell=True)\n+subprocess.run(cmd, shell=True)  # comment\n",
            explanation="still vulnerable",
        )
        res_noop = fixer.verify(noop_vuln, ctx)
        assert res_noop.finding_eliminated is False
        assert res_noop.passed is False
