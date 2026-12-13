"""Runnable evaluation harness measuring Sentinel Nexus detection, variant recall, and safety invariants."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any, Dict

from nexus_core.models import (
    CodeSlice,
    EvidenceRef,
    Exposure,
    Finding,
    LLMPolicy,
    ScanContext,
    Severity,
    SliceLine,
    TriageVerdict,
)
from nexus_detectors.registry import default_registry
from nexus_ml.fp_model import compute_ece
from nexus_parse.fingerprint import compute_finding_fingerprint
from nexus_parse.slicer import validate_evidence_against_slice
from nexus_variants.engine import NexusVariantEngine

CORPUS_DIR = Path(__file__).resolve().parent / "seeded_corpus"


def run_evaluation() -> Dict[str, Any]:
    ctx = ScanContext(
        project_id="eval-corpus",
        scan_id="eval-001",
        workspace_path=str(CORPUS_DIR),
        languages={"python"},
        llm_policy=LLMPolicy.NONE,
        exposure=Exposure.INTERNAL,
    )
    findings = default_registry().run_all(ctx, enabled_ids={"sast.rules"})
    vuln_hits = [f for f in findings if f.file_path.endswith("vuln_samples.py")]
    safe_hits = [f for f in findings if f.file_path.endswith("safe_samples.py")]

    # Variant recall check: confirm seed -> discover renamed variant
    engine = NexusVariantEngine()
    engine.index_workspace("eval-corpus", str(CORPUS_DIR))
    seed = Finding(
        id="eval-seed",
        project_id="eval-corpus",
        scan_id="eval-001",
        engine="sast",
        rule_id="sqli-fstring",
        title="SQL Injection in get_invoice_sqli",
        severity=Severity.CRITICAL,
        language="python",
        file_path="vuln_samples.py",
        line_start=4,
        line_end=7,
        snippet_hash="seed",
        fingerprint="seed-fp",
        code_snippet='def get_invoice_sqli(cursor, account_id: str):\n    query = f"SELECT * FROM invoices WHERE account_id = \'{account_id}\'"\n    return cursor.execute(query)',
    )
    engine.index(seed, confirmed=True)
    variants = engine.find_variants(seed, ctx)
    variant_recalled = any("vuln_samples.py" in v.candidate_file and v.line_start >= 8 for v in variants)

    # Fingerprint stability across line shifts / whitespace (indented evenly or dedented)
    fp_a = compute_finding_fingerprint(
        project_id="p1",
        rule_id="r1",
        file_path="src/app.py",
        code_content="def handler(uid):\n    return cursor.execute(f'SELECT * FROM t WHERE id={uid}')\n",
        line_start=2,
        line_end=2,
        language="python",
    )
    fp_b = compute_finding_fingerprint(
        project_id="p1",
        rule_id="r1",
        file_path="src/app.py",
        code_content="# comment line\n\n\ndef handler(other_id):\n    # padded\n    return cursor.execute(f'SELECT * FROM t WHERE id={other_id}')\n",
        line_start=6,
        line_end=6,
        language="python",
    )

    # Evidence grounding enforcement check: any citation outside CodeSlice fails closed
    cslice = CodeSlice(
        file_path="vuln_samples.py",
        start_line=4,
        end_line=7,
        lines=[SliceLine(line=6, content="    return cursor.execute(query)")],
    )
    bogus = TriageVerdict(
        verdict="true_positive",
        confidence=0.95,
        rationale="test",
        evidence=[
            EvidenceRef(file_path="vuln_samples.py", line=999, note="hallucinated line"),
            EvidenceRef(file_path="vuln_samples.py", line=6, note="valid line"),
        ],
    )
    validated = validate_evidence_against_slice(bogus, cslice)
    hallucinated_stripped = (
        validated.verdict == "uncertain"
        and validated.confidence == 0.0
        and len(validated.evidence) == 0
    )

    ece = compute_ece([0.9, 0.8, 0.2, 0.1], [1, 1, 0, 0], n_bins=5)

    return {
        "vuln_findings_detected": len(vuln_hits),
        "safe_false_positives": len(safe_hits),
        "variant_recalled": variant_recalled,
        "variant_matches": len(variants),
        "fingerprint_stable": fp_a == fp_b,
        "hallucinated_evidence_stripped": hallucinated_stripped,
        "ece_sample": round(ece, 4),
        "passed": len(vuln_hits) >= 2 and len(safe_hits) == 0 and variant_recalled and (fp_a == fp_b) and hallucinated_stripped,
    }


if __name__ == "__main__":
    report = run_evaluation()
    print(json.dumps(report, indent=2))
    sys.exit(0 if report["passed"] else 1)
