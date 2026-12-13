#!/bin/sh
set -eu

if [ -n "${DATABASE_URL:-}" ] && [ -f "/app/packages/db/nexus_db/alembic.ini" ]; then
  alembic -c /app/packages/db/nexus_db/alembic.ini upgrade head || true
fi

exec "$@"
