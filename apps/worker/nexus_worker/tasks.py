"""Celery task definitions wrapping Sentinel Nexus worker workflows."""

from __future__ import annotations

import logging
from typing import Any, Dict, Optional

from nexus_core.events import DomainEvent, event_bus
from nexus_core.models import AnalysisDepth
from nexus_db.sqlite_store import db
from nexus_risk.intel_sync import BlastRadiusSweeper, CISAService, EPSSService
from nexus_worker.celery_app import celery_app
from nexus_worker.pipeline import run_scan_pipeline

logger = logging.getLogger("nexus.worker.tasks")


@celery_app.task(name="nexus.execute_scan")
def execute_scan_task(
    project_id: str,
    scan_id: Optional[str] = None,
    workspace_path: Optional[str] = None,
    scan_type: str = "full",
    ref: Optional[str] = None,
    depth: str = "standard",
) -> Dict[str, Any]:
    res = run_scan_pipeline(
        project_id=project_id,
        scan_id=scan_id,
        workspace_path=workspace_path,
        scan_type=scan_type,
        ref=ref,
        analysis_depth=AnalysisDepth(depth),
    )
    return {
        "scan_id": res.scan_id,
        "project_id": res.project_id,
        "status": res.status,
        "total_findings": res.total_findings,
        "variants_discovered": res.variants_discovered,
        "triaged_count": res.triaged_count,
        "patches_proposed": res.patches_proposed,
        "error_message": res.error_message,
    }


@celery_app.task(name="nexus.sync_threat_intel")
def sync_threat_intel_task(
    epss_version: str = "v2025.03.14",
    epss_date: str = "2025-03-14",
) -> Dict[str, Any]:
    cisa = CISAService()
    epss = EPSSService()
    batch_res = epss.ingest_feed_batch(
        model_version=epss_version,
        score_date=epss_date,
        scores=[],
    )
    blast = BlastRadiusSweeper.sweep_org(db)
    event_bus.publish(
        DomainEvent(
            event_type="threat_intel.synced",
            payload={
                "epss": batch_res,
                "cisa_kev_catalog_size": len(getattr(cisa, "_cache", {})),
                "kev_blast_impacted_projects": blast["impacted_projects_count"],
            },
        )
    )
    return {"status": "synced", "epss": batch_res, "blast_radius": blast}


@celery_app.task(name="nexus.retrain_fp_model")
def retrain_fp_model_task() -> Dict[str, Any]:
    """Execute Diagram 06 ML feedback training jobs (FP classifier, forecast, variant blend)."""
    from nexus_ml.registry import ModelRegistryService
    from nexus_ml.trainer import TrainingJobService

    reg = ModelRegistryService()
    trainer = TrainingJobService()
    return {
        "fp_job": trainer.run_fp_training_job(db, reg),
        "forecast_job": trainer.run_forecast_training_job(db, reg),
        "variant_job": trainer.run_variant_calibration_job(db, reg),
    }
