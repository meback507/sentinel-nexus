"""Celery configuration with automatic synchronous/threaded fallback when Redis/Celery is absent."""

from __future__ import annotations

import os
from typing import Any, Callable

try:
    from celery import Celery  # type: ignore
except ImportError:  # pragma: no cover
    Celery = None


BROKER_URL = os.getenv("CELERY_BROKER_URL") or os.getenv("REDIS_URL") or "redis://localhost:6379/0"
RESULT_BACKEND = os.getenv("CELERY_RESULT_BACKEND") or BROKER_URL

if Celery is not None:
    celery_app = Celery("nexus_worker", broker=BROKER_URL, backend=RESULT_BACKEND)
    celery_app.conf.update(
        task_serializer="json",
        result_serializer="json",
        accept_content=["json"],
        task_always_eager=os.getenv("CELERY_TASK_ALWAYS_EAGER", "true").lower() == "true",
        worker_concurrency=int(os.getenv("WORKER_CONCURRENCY", "4")),
    )
else:  # pragma: no cover
    class _LocalCeleryShim:
        """Minimal drop-in decorator shim when Celery isn't installed locally."""

        def task(self, *_args: Any, **_kwargs: Any) -> Callable[[Callable[..., Any]], Callable[..., Any]]:
            def _wrap(fn: Callable[..., Any]) -> Callable[..., Any]:
                fn.delay = lambda *a, **kw: fn(*a, **kw)  # type: ignore[attr-defined]
                return fn

            return _wrap

    celery_app = _LocalCeleryShim()
