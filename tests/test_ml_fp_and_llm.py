"""Verify LLM Gateway safety controls, secret redaction, evidence slice validation, and ML FP policy."""

from __future__ import annotations

import json

from nexus_core.models import (
    CodeSlice,
    EvidenceRef,
    FPScore,
    Finding,
    LLMPolicy,
    LLMRequest,
    Severity,
    SliceLine,
    TriageVerdict,
)
from nexus_llm.gateway import DefaultLLMGateway
from nexus_llm.redaction import SecretRedactor
from nexus_ml.features import build_feature_vector
from nexus_ml.fp_model import NexusFPModel, compute_ece
from nexus_ml.policy import apply_fp_decision_policy, rank_review_queue
from nexus_ml.registry import ModelRecord, ModelRegistryService, compute_psi
from nexus_parse.slicer import validate_evidence_against_slice


def test_secret_redactor_masks_and_restores_credentials():
    raw_prompt = (
        "aws_access_key = 'AKIAIOSFODNN7EXAMPLE'\n"
        "gh = 'ghp_1234567890abcdefghijklmnopqrstuvwxyz1234'\n"
        "pg = 'postgresql://dbadmin:SuperSecretPass!@db.internal:5432/prod'\n"
    )
    res = SecretRedactor.redact(raw_prompt)
    assert "AKIAIOSFODNN7EXAMPLE" not in res.redacted_text
    assert "ghp_1234567890" not in res.redacted_text
    assert "SuperSecretPass" not in res.redacted_text
    assert res.redacted_count >= 3
    restored = SecretRedactor.restore(res.redacted_text, res.placeholder_map)
    assert restored == raw_prompt


def test_llm_gateway_policy_budget_and_redaction_enforcement():
    captured_prompts: list[str] = []

    def _mock_transport(url: str, payload: dict, headers: dict) -> dict:
        captured_prompts.append(json.dumps(payload))
        return {
            "text": json.dumps(
                {
                    "verdict": "true_positive",
                    "confidence": 0.9,
                    "rationale": "Verified SQL sink without parameterization",
                    "evidence": [{"file_path": "app.py", "line": 4, "note": "cursor.execute"}],
                }
            ),
            "tokens_in": 120,
            "tokens_out": 60,
        }

    # 1. Policy blocks external provider under LOCAL_ONLY
    ext_gw = DefaultLLMGateway(provider="openai", transport=_mock_transport)
    blocked = ext_gw.complete(
        LLMRequest(
            template_id="triage.v1",
            template_version="1.0",
            system_prompt="sys",
            user_prompt="user",
            output_schema={"required": ["verdict"]},
            project_id="p1",
            scan_id="s1",
            llm_policy=LLMPolicy.LOCAL_ONLY,
        )
    )
    assert blocked.success is False
    assert "local_only" in (blocked.error or "").lower()

    # 2. Local provider succeeds with secret redacted before transport receives payload
    local_gw = DefaultLLMGateway(
        provider="ollama",
        endpoint_url="http://127.0.0.1:11434",
        transport=_mock_transport,
    )
    res = local_gw.complete(
        LLMRequest(
            template_id="triage.v1",
            template_version="1.0",
            system_prompt="sys",
            user_prompt="Check AKIAIOSFODNN7EXAMPLE in app.py",
            output_schema={"required": ["verdict"]},
            project_id="p1",
            scan_id="s1",
            llm_policy=LLMPolicy.LOCAL_ONLY,
        )
    )
    assert res.success is True
    assert "AKIAIOSFODNN7EXAMPLE" not in captured_prompts[-1]

    # 3. Paid provider enforces monthly budget cap
    paid_gw = DefaultLLMGateway(
        provider="openai",
        api_key="sk-fake-test-key",
        monthly_budget_usd=0.00001,
        transport=_mock_transport,
    )
    first_paid = paid_gw.complete(
        LLMRequest(
            template_id="triage.v1",
            template_version="1.0",
            system_prompt="sys",
            user_prompt="Analyze query A in app.py",
            output_schema={"required": ["verdict"]},
            project_id="p1",
            scan_id="s1",
            llm_policy=LLMPolicy.EXTERNAL_OK,
        )
    )
    assert first_paid.success is True
    over_budget = paid_gw.complete(
        LLMRequest(
            template_id="triage.v1",
            template_version="1.0",
            system_prompt="sys",
            user_prompt="Different query exceeding budget",
            output_schema={"required": ["verdict"]},
            project_id="p1",
            scan_id="s1",
            llm_policy=LLMPolicy.EXTERNAL_OK,
        )
    )
    assert over_budget.success is False
    assert "budget" in (over_budget.error or "").lower()


def test_evidence_validation_discards_hallucinated_lines():
    cslice = CodeSlice(
        file_path="src/auth.py",
        start_line=10,
        end_line=12,
        lines=[SliceLine(line=10, content="def login(u):"), SliceLine(line=11, content="    cur.execute(u)")],
    )
    verdict_bad = TriageVerdict(
        verdict="false_positive",
        confidence=0.95,
        rationale="Claiming sanitizer at nonexistent line 250",
        evidence=[EvidenceRef(file_path="src/auth.py", line=250, note="fabricated")],
    )
    out = validate_evidence_against_slice(verdict_bad, cslice)
    assert out.verdict == "uncertain"
    assert out.confidence == 0.0
    assert out.evidence == []


def test_fp_safety_guard_blocks_critical_and_secrets():
    model = NexusFPModel()
    crit_finding = Finding(
        id="f-crit",
        project_id="p1",
        scan_id="s1",
        engine="sast.rules",
        rule_id="PY-SQLI",
        title="Critical SQLi in test_handler",
        severity=Severity.CRITICAL,
        cvss_score=9.8,
        in_kev=True,
        file_path="tests/test_api.py",
        line_start=5,
        line_end=5,
    )
    fv = build_feature_vector(crit_finding)
    fp = model.score(crit_finding, fv)
    # Even if LLM says false_positive with high score, safety guard must block auto-suppress
    decision = apply_fp_decision_policy(
        crit_finding,
        FPScore(p_false_positive=0.99, model_version=fp.model_version),
        TriageVerdict(
            verdict="false_positive",
            confidence=0.99,
            rationale="test dir",
            evidence=[EvidenceRef(file_path="tests/test_api.py", line=5)],
        ),
    )
    assert decision.action != "suppress_by_model"
    assert decision.auto_suppress_blocked_by_safety is True


def test_model_registry_promotion_gate_and_drift():
    reg = ModelRegistryService()
    reg.register(ModelRecord(name="fp", version="v1", stage="active", metrics={"auc_pr": 0.72, "ece": 0.03}))
    reg.register(
        ModelRecord(
            name="fp",
            version="v2_bad",
            stage="shadow",
            metrics={"auc_pr": 0.80, "ece": 0.12, "suppressed_tp_rate": 0.0, "shadow_findings": 600},
        )
    )
    reg.register(
        ModelRecord(
            name="fp",
            version="v2_good",
            stage="shadow",
            metrics={"auc_pr": 0.82, "ece": 0.03, "suppressed_tp_rate": 0.005, "shadow_findings": 600},
        )
    )
    ok_bad, reasons = reg.promote("fp", "v2_bad")
    assert ok_bad is False
    assert any("ECE" in r for r in reasons)

    ok_good, _ = reg.promote("fp", "v2_good")
    assert ok_good is True
    assert reg.get_active("fp").version == "v2_good"
    assert compute_psi([0.1, 0.2, 0.3], [0.1, 0.2, 0.3]) == 0.0
    assert compute_ece([0.9, 0.1], [1, 0]) <= 0.15
    assert rank_review_queue([(Finding(id="f1", project_id="p1", scan_id="s1", engine="sast", rule_id="r", title="t", file_path="a.py", composite_risk_score=80.0), FPScore(p_false_positive=0.5, model_version="v1"))])
