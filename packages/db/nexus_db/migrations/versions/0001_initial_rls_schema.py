"""Initial Sentinel Nexus schema + PostgreSQL pgvector and RLS policies.

Revision ID: 0001_initial_rls_schema
Revises:
Create Date: 2026-12-11
"""

from __future__ import annotations

from alembic import op
from sqlalchemy.orm import Session

from nexus_db.models import Base
from nexus_db.rls import apply_postgres_rls

revision = "0001_initial_rls_schema"
down_revision = None
branch_labels = None
depends_on = None


def upgrade() -> None:
    bind = op.get_bind()
    if bind.dialect.name == "postgresql":
        op.execute("CREATE EXTENSION IF NOT EXISTS vector")
    Base.metadata.create_all(bind=bind)
    if bind.dialect.name == "postgresql":
        op.execute("ALTER TABLE code_vectors ADD COLUMN IF NOT EXISTS embedding vector(768)")
        op.execute(
            "CREATE INDEX IF NOT EXISTS ix_code_vectors_embedding_hnsw "
            "ON code_vectors USING hnsw (embedding vector_cosine_ops)"
        )
        session = Session(bind=bind)
        apply_postgres_rls(session)
        session.flush()


def downgrade() -> None:
    bind = op.get_bind()
    Base.metadata.drop_all(bind=bind)
