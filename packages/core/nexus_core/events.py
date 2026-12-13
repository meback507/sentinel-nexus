"""Typed domain event bus for Sentinel Nexus pipeline stages.

Supports local in-memory subscribers (tests / single-node dev) and optional
Redis Streams publishing when REDIS_URL is configured and redis-py is installed.
"""

from __future__ import annotations

import json
import logging
import uuid
from collections import defaultdict
from datetime import datetime, timezone
from typing import Any, Callable
from pydantic import BaseModel, Field

logger = logging.getLogger("nexus.events")


class DomainEvent(BaseModel):
    event_id: str = Field(default_factory=lambda: uuid.uuid4().hex)
    event_type: str
    occurred_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    scan_id: str | None = None
    project_id: str | None = None
    payload: dict[str, Any] = Field(default_factory=dict)


EventHandler = Callable[[DomainEvent], None]


class EventBus:
    """Pub/sub event bus with optional Redis Streams mirroring."""

    def __init__(self, redis_url: str | None = None) -> None:
        self._subscribers: dict[str, list[EventHandler]] = defaultdict(list)
        self._history: list[DomainEvent] = []
        self._redis_url = redis_url

    def subscribe(self, event_type: str, handler: EventHandler) -> None:
        self._subscribers[event_type].append(handler)

    def publish(self, event: DomainEvent) -> None:
        self._history.append(event)
        if len(self._history) > 1000:
            self._history = self._history[-500:]

        for handler in self._subscribers.get(event.event_type, []):
            try:
                handler(event)
            except Exception as exc:  # pragma: no cover - defensive isolation
                logger.warning("Event handler error for %s: %s", event.event_type, exc)

        for handler in self._subscribers.get("*", []):
            try:
                handler(event)
            except Exception as exc:  # pragma: no cover
                logger.warning("Wildcard event handler error for %s: %s", event.event_type, exc)

        if self._redis_url:
            self._publish_redis_stream(event)

    def _publish_redis_stream(self, event: DomainEvent) -> None:
        try:
            import redis  # type: ignore

            client = redis.Redis.from_url(self._redis_url, socket_timeout=1.0)
            client.xadd(
                "nexus:events",
                {
                    "event_id": event.event_id,
                    "event_type": event.event_type,
                    "occurred_at": event.occurred_at,
                    "payload": json.dumps(event.model_dump()),
                },
                maxlen=10000,
                approximate=True,
            )
        except Exception as exc:
            logger.debug("Redis stream mirror skipped: %s", exc)

    def recent_events(self, scan_id: str | None = None, limit: int = 100) -> list[DomainEvent]:
        items = self._history if not scan_id else [e for e in self._history if e.scan_id == scan_id]
        return items[-limit:]

    def clear(self) -> None:
        self._history.clear()


event_bus = EventBus()
