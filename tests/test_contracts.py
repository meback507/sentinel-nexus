"""Verify all Sentinel Nexus engines satisfy @runtime_checkable Protocol contracts and ORM schema integrity."""

from __future__ import annotations

import os
import tempfile

from sqlalchemy import inspect

from nexus_core.contracts import (
    Detector,
    FalsePositiveModel,
    Fixer,
    Forecaster,
    LLMGateway,
    RiskScorer,
    Triager,
    VariantMatcher,
)
from nexus_db.models import Base
from nexus_db.rls import POSTGRES_RLS_STATEMENTS
from nexus_db.session import build_engine, init_orm_schema
from nexus_detectors import (
    APISpecDetector,
    IaCDetector,
    LLMGuardDetector,
    SASTDetector,
    SCADetector,
    SecretDetector,
    ThreatGateDetector,
)
from nexus_fix.fixer import NexusFixer
from nexus_llm.gateway import DefaultLLMGateway
from nexus_ml.fp_model import NexusFPModel
from nexus_ml.triage import NexusTriager
from nexus_risk.forecaster import IncidentForecaster
from nexus_risk.scorer import NexusRiskScorer
from nexus_variants.engine import NexusVariantEngine


def test_all_detectors_satisfy_detector_protocol():
    for cls in (
        SASTDetector,
        SCADetector,
        SecretDetector,
        IaCDetector,
        APISpecDetector,
        LLMGuardDetector,
        ThreatGateDetector,
    ):
        inst = cls()
        assert isinstance(inst, Detector), f"{cls.__name__} must satisfy Detector Protocol"
        assert inst.id
        assert len(inst.languages) >= 1


def test_core_engines_satisfy_protocols():
    gw = DefaultLLMGateway(provider="none")
    assert isinstance(gw, LLMGateway)
    assert isinstance(NexusVariantEngine(), VariantMatcher)
    assert isinstance(NexusFPModel(), FalsePositiveModel)
    assert isinstance(NexusTriager(llm_gateway=gw), Triager)
    assert isinstance(NexusRiskScorer(), RiskScorer)
    assert isinstance(IncidentForecaster(), Forecaster)
    assert isinstance(NexusFixer(llm_gateway=gw), Fixer)


def test_orm_schema_and_postgres_rls_ddl():
    expected_tables = {
        "orgs",
        "users",
        "projects",
        "project_members",
        "scans",
        "findings",
        "finding_scores",
        "triage_events",
        "variants",
        "code_vectors",
        "learned_rules",
        "project_memories",
        "incident_links",
        "model_registry",
        "audit_log",
    }
    assert expected_tables.issubset(set(Base.metadata.tables.keys()))

    # Verify SQLite ORM DDL execution succeeds cleanly
    with tempfile.TemporaryDirectory() as tmpdir:
        db_file = os.path.join(tmpdir, "orm_test.db")
        eng = build_engine(f"sqlite:///{db_file}")
        init_orm_schema(eng)
        actual_tables = set(inspect(eng).get_table_names())
        eng.dispose()
        assert expected_tables.issubset(actual_tables)

    joined_rls = "\n".join(POSTGRES_RLS_STATEMENTS)
    for tbl in ("projects", "scans", "findings", "audit_log"):
        assert f"ALTER TABLE {tbl} ENABLE ROW LEVEL SECURITY" in joined_rls
