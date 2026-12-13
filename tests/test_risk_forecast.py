"""Verify Risk Scorer formula, EPSS model versioning alert, Forecast calibration basis, and Hash-Chained Audit Log."""

from __future__ import annotations

import tempfile

from nexus_core.events import event_bus
from nexus_core.models import ActionQuadrant, Exposure, Finding, Reachability, RiskContext, Severity
from nexus_db.sqlite_store import SentinelDB
from nexus_risk.forecaster import IncidentForecaster
from nexus_risk.intel_sync import EPSSService
from nexus_risk.scorer import NexusRiskScorer


def test_nexus_risk_scorer_section_12_formula_and_kev_override():
    scorer = NexusRiskScorer()
    f = Finding(
        id="f-log4j",
        project_id="p1",
        scan_id="s1",
        engine="sca.manifests",
        rule_id="SCA-LOG4J",
        cve="CVE-2021-44228",
        cwe="CWE-502",
        title="Log4Shell RCE",
        severity=Severity.CRITICAL,
        cvss_score=10.0,
        file_path="pom.xml",
    )
    res = scorer.score(
        f,
        RiskContext(exposure=Exposure.INTERNET, data_sensitivity=5, reachability=Reachability.REACHABLE),
    )
    assert res.in_kev is True
    assert res.risk_score >= 95.0
    assert res.quadrant == ActionQuadrant.ACT_NOW
    assert res.sla_days == 2


def test_epss_version_change_triggers_rebaseline_alert():
    event_bus.clear()
    svc = EPSSService(default_model_version="v2025.03.14")
    r1 = svc.ingest_feed_batch(model_version="v2025.03.14", score_date="2025-03-14", scores=[])
    assert r1["rebaseline_alert"] is False

    r2 = svc.ingest_feed_batch(
        model_version="v2025.06.01",
        score_date="2025-06-01",
        scores=[{"cve": "CVE-2024-0001", "epss": 0.42, "percentile": 0.91}],
    )
    assert r2["rebaseline_alert"] is True
    events = event_bus.recent_events()
    assert any(ev.event_type == "epss.version_changed" for ev in events)


def test_forecaster_basis_transitions_from_blend_to_learned():
    forecaster = IncidentForecaster()
    f = Finding(
        id="f1",
        project_id="p1",
        scan_id="s1",
        engine="sca.manifests",
        rule_id="CVE-TEST",
        cve="CVE-2024-9999",
        title="Remote RCE",
        severity=Severity.HIGH,
        cvss_score=8.1,
        epss_score=0.25,
        file_path="req.txt",
    )
    fc_blend = forecaster.forecast(f, RiskContext(incident_links_count=10, exposure=Exposure.INTERNET))
    assert fc_blend.basis in {"epss_blend", "prior_only"}
    assert 0.0 <= fc_blend.p_30d <= fc_blend.p_90d <= fc_blend.p_180d <= 1.0

    records = [
        (
            {
                "internet": 1.0 if i % 2 == 0 else 0.0,
                "reachable": 1.0 if i % 3 == 0 else 0.0,
                "variant_norm": 0.4,
                "severity_norm": 0.8 if i % 2 == 0 else 0.3,
            },
            1 if (i % 2 == 0 and i % 3 == 0) else 0,
        )
        for i in range(120)
    ]
    fit_stats = forecaster.fit_synthetic_or_incident_links(records)
    assert fit_stats["samples"] == 120.0
    fc_learned = forecaster.forecast(f, RiskContext(incident_links_count=120, exposure=Exposure.INTERNET))
    assert fc_learned.basis == "learned"


def test_audit_log_hash_chain_detects_tampering():
    with tempfile.TemporaryDirectory() as tmpdir:
        store = SentinelDB(db_path=f"{tmpdir}/audit_chain.db")
        store.append_audit_log(event_type="auth.login", user="alice", details={"ok": True})
        store.append_audit_log(event_type="finding.triaged", user="alice", details={"status": "confirmed"})
        valid_before, count = store.verify_audit_chain("org_default")
        assert valid_before is True
        assert count == 2

        # Directly tamper row 1 details in SQLite -> hash chain verification MUST fail
        with store._get_conn() as conn:
            conn.execute("UPDATE audit_logs SET details = '{\"ok\": false}' WHERE event_type = 'auth.login'")
        valid_after, _ = store.verify_audit_chain("org_default")
        assert valid_after is False
