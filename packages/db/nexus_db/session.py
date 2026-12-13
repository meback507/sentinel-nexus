"""SQLAlchemy engine and session factory supporting PostgreSQL+pgvector and SQLite."""

from __future__ import annotations

import os
from contextlib import contextmanager
from typing import Iterator

from sqlalchemy import create_engine, event
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session, sessionmaker

from nexus_core.settings import get_settings
from nexus_db.models import Base
from nexus_db.rls import set_rls_context


def build_engine(database_url: str | None = None) -> Engine:
    """Create a configured SQLAlchemy engine for Postgres or SQLite."""
    url = database_url or os.environ.get("DATABASE_URL") or get_settings().database_url
    connect_args: dict[str, object] = {}
    if url.startswith("sqlite"):
        connect_args["check_same_thread"] = False
    engine = create_engine(url, connect_args=connect_args, future=True, pool_pre_ping=True)

    if url.startswith("sqlite"):
        @event.listens_for(engine, "connect")
        def _set_sqlite_pragma(dbapi_connection, _connection_record) -> None:
            cursor = dbapi_connection.cursor()
            cursor.execute("PRAGMA foreign_keys=ON")
            cursor.close()

    return engine


_DEFAULT_ENGINE: Engine | None = None
_SessionLocal: sessionmaker[Session] | None = None


def get_engine() -> Engine:
    global _DEFAULT_ENGINE, _SessionLocal
    if _DEFAULT_ENGINE is None:
        _DEFAULT_ENGINE = build_engine()
        _SessionLocal = sessionmaker(bind=_DEFAULT_ENGINE, autoflush=False, autocommit=False, expire_on_commit=False)
    return _DEFAULT_ENGINE


def init_orm_schema(engine: Engine | None = None) -> None:
    """Create ORM tables directly (useful for SQLite tests when Alembic is skipped)."""
    target = engine or get_engine()
    Base.metadata.create_all(bind=target)


@contextmanager
def db_session(
    *,
    user_id: str | None = None,
    role: str = "developer",
    org_id: str = "org_default",
    user_email: str = "",
) -> Iterator[Session]:
    """Provide a transactional SQLAlchemy session with optional PostgreSQL RLS binding."""
    get_engine()
    assert _SessionLocal is not None
    session = _SessionLocal()
    try:
        if user_id:
            set_rls_context(session, user_id=user_id, role=role, org_id=org_id, user_email=user_email)
        yield session
        session.commit()
    except Exception:
        session.rollback()
        raise
    finally:
        session.close()
