"""SQLAlchemy engine and session factory supporting PostgreSQL+pgvector and SQLite."""

from __future__ import annotations

import json
import os
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator

from sqlalchemy import create_engine, event, text
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session, sessionmaker

from nexus_core.settings import get_settings
from nexus_db.models import Base, CodeVector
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


def run_alembic_upgrade(database_url: str | None = None) -> str:
    """Programmatically run Alembic `upgrade head` against PostgreSQL or SQLite."""
    from alembic import command
    from alembic.config import Config

    pkg_dir = Path(__file__).resolve().parent
    ini_path = pkg_dir / "alembic.ini"
    cfg = Config(str(ini_path))
    cfg.set_main_option("script_location", str(pkg_dir / "migrations"))
    target_url = database_url or os.environ.get("DATABASE_URL") or get_settings().database_url
    cfg.set_main_option("sqlalchemy.url", target_url)
    prev_env = os.environ.get("DATABASE_URL")
    if database_url is not None:
        os.environ["DATABASE_URL"] = target_url
    try:
        command.upgrade(cfg, "head")
    finally:
        if database_url is not None:
            if prev_env is None:
                os.environ.pop("DATABASE_URL", None)
            else:
                os.environ["DATABASE_URL"] = prev_env
    return target_url


def search_similar_code_vectors(
    session: Session,
    *,
    project_id: str,
    query_vector: list[float],
    top_k: int = 10,
) -> list[dict[str, Any]]:
    """Query similar code vectors using pgvector HNSW cosine distance (`<=>`) on Postgres or cosine fallback."""
    dialect_name = session.bind.dialect.name if session.bind is not None else "sqlite"
    if dialect_name == "postgresql" and query_vector:
        vec_lit = "[" + ",".join(str(float(x)) for x in query_vector) + "]"
        try:
            rows = session.execute(
                text(
                    "SELECT id, file_path, symbol_name, ast_hash, snippet_preview, "
                    "1 - (embedding <=> CAST(:qvec AS vector)) AS similarity "
                    "FROM code_vectors WHERE project_id = :pid AND embedding IS NOT NULL "
                    "ORDER BY embedding <=> CAST(:qvec AS vector) LIMIT :k"
                ),
                {"qvec": vec_lit, "pid": project_id, "k": top_k},
            ).fetchall()
            if rows:
                return [dict(r._mapping) for r in rows]
        except Exception:
            pass

    from nexus_variants.t3_embedding import cosine_similarity

    all_rows = session.query(CodeVector).filter(CodeVector.project_id == project_id).all()
    scored = []
    for row in all_rows:
        emb = row.embedding_json if isinstance(row.embedding_json, list) else json.loads(row.embedding_json or "[]")
        sim = cosine_similarity(query_vector, emb)
        scored.append({
            "id": row.id,
            "file_path": row.file_path,
            "symbol_name": row.symbol_name,
            "ast_hash": row.ast_hash,
            "snippet_preview": row.snippet_preview,
            "similarity": sim,
        })
    scored.sort(key=lambda r: float(r["similarity"]), reverse=True)
    return scored[:top_k]
