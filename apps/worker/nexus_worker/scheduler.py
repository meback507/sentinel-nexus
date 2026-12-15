"""Continuous scanning & threat-intel sync scheduler (replaces legacy no-op scheduler)."""

from __future__ import annotations

import datetime as dt
import logging
import os
import threading
import time
from typing import Any, Dict, List, Optional

from nexus_db.sqlite_store import db
from nexus_worker.tasks import execute_scan_task, sync_threat_intel_task

logger = logging.getLogger("nexus.worker.scheduler")


class ScanScheduler:
    """Thread-safe daemon managing scheduled project scans and daily EPSS/CISA sync."""

    def __init__(self) -> None:
        self.schedules: Dict[str, Dict[str, Any]] = {}
        self.retrain_config: Dict[str, Any] = {
            "enabled": os.getenv("AUTO_RETRAIN_ENABLED", "false").lower() == "true",
            "interval_hours": int(os.getenv("AUTO_RETRAIN_INTERVAL_HOURS", "24") or 24),
            "last_run": None,
            "next_run": None,
            "last_summary": None,
        }
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None
        self.running = False

    def set_retrain_schedule(self, *, enabled: bool, interval_hours: int = 24) -> Dict[str, Any]:
        now = dt.datetime.now(dt.timezone.utc)
        hours = max(1, min(720, int(interval_hours)))
        self.retrain_config["enabled"] = bool(enabled)
        self.retrain_config["interval_hours"] = hours
        self.retrain_config["next_run"] = (now + dt.timedelta(hours=hours)).isoformat() if enabled else None
        return dict(self.retrain_config)

    def get_retrain_schedule(self) -> Dict[str, Any]:
        return dict(self.retrain_config)

    def run_retrain_cycle(self, store: Any = None, registry: Any = None) -> Dict[str, Any]:
        """Run all Diagram 06 training jobs (FP, forecast, variant blend, embedding fine-tune)."""
        from nexus_ml.registry import ModelRegistryService
        from nexus_ml.trainer import TrainingJobService

        active_db = store or db
        reg = registry or ModelRegistryService()
        trainer = TrainingJobService()
        summary = {
            "executed_at": dt.datetime.now(dt.timezone.utc).isoformat(),
            "fp_job": trainer.run_fp_training_job(active_db, reg),
            "forecast_job": trainer.run_forecast_training_job(active_db, reg),
            "variant_job": trainer.run_variant_calibration_job(active_db, reg),
            "embedding_job": trainer.run_embedding_finetune_job(active_db, reg),
        }
        now = dt.datetime.now(dt.timezone.utc)
        self.retrain_config["last_run"] = now.isoformat()
        if self.retrain_config.get("enabled"):
            self.retrain_config["next_run"] = (
                now + dt.timedelta(hours=int(self.retrain_config.get("interval_hours") or 24))
            ).isoformat()
        self.retrain_config["last_summary"] = summary
        active_db.append_audit_log(
            event_type="ml.retrain_cycle_completed",
            user="system-scheduler",
            details={
                "fp_status": summary["fp_job"].get("status"),
                "forecast_status": summary["forecast_job"].get("status"),
                "variant_status": summary["variant_job"].get("status"),
                "embedding_status": summary["embedding_job"].get("status"),
            },
        )
        return summary

    def start(self) -> None:
        if self.running:
            return
        self._stop_event.clear()
        self.running = True
        self._thread = threading.Thread(target=self._run_loop, name="nexus-scheduler", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self.running = False
        self._stop_event.set()
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=2)

    def add_schedule(
        self,
        project_id: str,
        project_name: str,
        cron_type: str = "daily",
        scan_type: str = "full",
    ) -> Dict[str, Any]:
        now = dt.datetime.now(dt.timezone.utc)
        hours = {"hourly": 1, "daily": 24, "weekly": 168}.get(cron_type.lower(), 24)
        schedule = {
            "project_id": project_id,
            "project_name": project_name,
            "cron_type": cron_type,
            "scan_type": scan_type,
            "enabled": True,
            "last_run": None,
            "next_run": (now + dt.timedelta(hours=hours)).isoformat(),
        }
        self.schedules[project_id] = schedule
        return schedule

    def remove_schedule(self, project_id: str) -> bool:
        return self.schedules.pop(project_id, None) is not None

    def get_schedules(self) -> List[Dict[str, Any]]:
        return list(self.schedules.values())

    def tick_once(self) -> int:
        """Evaluate due schedules once and dispatch scan + threat-intel + retrain tasks."""
        now = dt.datetime.now(dt.timezone.utc)
        dispatched = 0
        for pid, sched in list(self.schedules.items()):
            if not sched.get("enabled"):
                continue
            try:
                next_dt = dt.datetime.fromisoformat(sched["next_run"])
                if next_dt.tzinfo is None:
                    next_dt = next_dt.replace(tzinfo=dt.timezone.utc)
            except Exception:
                continue
            if now >= next_dt:
                project = db.get_project_by_id(pid)
                if not project:
                    continue
                sid = db.create_scan(pid, project["name"], sched.get("scan_type", "full"))
                execute_scan_task.delay(pid, scan_id=sid, scan_type=sched.get("scan_type", "full"))
                sched["last_run"] = now.isoformat()
                hours = {"hourly": 1, "daily": 24, "weekly": 168}.get(sched.get("cron_type", "daily").lower(), 24)
                sched["next_run"] = (now + dt.timedelta(hours=hours)).isoformat()
                dispatched += 1

        if self.retrain_config.get("enabled") and self.retrain_config.get("next_run"):
            try:
                r_next = dt.datetime.fromisoformat(str(self.retrain_config["next_run"]))
                if r_next.tzinfo is None:
                    r_next = r_next.replace(tzinfo=dt.timezone.utc)
                if now >= r_next:
                    self.run_retrain_cycle()
                    dispatched += 1
            except Exception:
                pass
        return dispatched

    @staticmethod
    def dispatch_sla_digest(store: Any = None, project_id: Optional[str] = None) -> Dict[str, Any]:
        """Compute SLA compliance & MTTR digest and send ChatOps/webhook alert."""
        from nexus_reports.compliance import SLADigestReporter
        from nexus_integrations.webhooks import WebhookNotifier

        active_db = store or db
        digest = SLADigestReporter.generate_digest(active_db, project_id=project_id)
        deliveries = WebhookNotifier().send_alert("sla_digest", digest)
        active_db.append_audit_log(
            event_type="sla.digest_dispatched",
            user="system-scheduler",
            project_id=project_id,
            details={"sla_compliance_pct": digest["sla_compliance_pct"], "overdue_count": digest["overdue_sla_count"]},
        )
        return {"digest": digest, "webhook_deliveries": deliveries}

    @staticmethod
    def evaluate_sla_escalations(store: Any = None) -> List[Dict[str, Any]]:
        """Detect overdue open findings past sla_days, emit ChatOps escalation alerts, and log audit trail."""
        active_db = store or db
        now = dt.datetime.now(dt.timezone.utc)
        escalated: List[Dict[str, Any]] = []
        try:
            from nexus_integrations.webhooks import WebhookNotifier
        except Exception:
            WebhookNotifier = None  # type: ignore

        for f in active_db.list_findings():
            status_val = str(f.get("status") or "open").lower()
            if status_val in {"resolved", "fixed", "false_positive", "mitigated", "accepted_risk", "accepted"}:
                continue
            sla_days = int(f.get("sla_days") or 30)
            raw_seen = str(f.get("first_seen") or "")
            if not raw_seen:
                continue
            try:
                seen_dt = dt.datetime.fromisoformat(raw_seen.replace("Z", "+00:00"))
                if seen_dt.tzinfo is None:
                    seen_dt = seen_dt.replace(tzinfo=dt.timezone.utc)
            except Exception:
                continue
            age_days = (now - seen_dt).total_seconds() / 86400.0
            if age_days > sla_days or bool(f.get("cisa_kev")):
                item = {
                    "finding_id": f.get("id"),
                    "project_id": f.get("project_id"),
                    "title": f.get("title"),
                    "severity": f.get("severity"),
                    "age_days": round(age_days, 1),
                    "sla_days": sla_days,
                    "cisa_kev": bool(f.get("cisa_kev")),
                }
                escalated.append(item)
                active_db.append_audit_log(
                    event_type="sla.escalated",
                    user="system-scheduler",
                    project_id=f.get("project_id"),
                    finding_id=f.get("id"),
                    details=item,
                )
        if escalated and WebhookNotifier is not None:
            WebhookNotifier().send_alert(
                "sla_breach",
                {"overdue_count": len(escalated), "escalated": escalated[:15]},
            )
        return escalated

    def _run_loop(self) -> None:
        sync_counter = 0
        while not self._stop_event.wait(30):
            try:
                self.tick_once()
                sync_counter += 1
                if sync_counter >= 120:  # ~1 hour
                    sync_threat_intel_task.delay()
                    sync_counter = 0
            except Exception as exc:
                logger.warning("Scheduler tick error: %s", exc)


scan_scheduler = ScanScheduler()
