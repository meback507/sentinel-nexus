"""Continuous scanning & threat-intel sync scheduler (replaces legacy no-op scheduler)."""

from __future__ import annotations

import datetime as dt
import logging
import threading
import time
from typing import Any, Dict, List

from nexus_db.sqlite_store import db
from nexus_worker.tasks import execute_scan_task, sync_threat_intel_task

logger = logging.getLogger("nexus.worker.scheduler")


class ScanScheduler:
    """Thread-safe daemon managing scheduled project scans and daily EPSS/CISA sync."""

    def __init__(self) -> None:
        self.schedules: Dict[str, Dict[str, Any]] = {}
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None
        self.running = False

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
        """Evaluate due schedules once and dispatch scan + threat-intel sync tasks."""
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
        return dispatched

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
