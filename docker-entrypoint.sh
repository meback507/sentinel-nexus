#!/bin/sh
set -eu

mkdir -p /app/data /app/reports /app/workspaces

if [ -n "${DATABASE_URL:-}" ] && [ -f "/app/packages/db/nexus_db/alembic.ini" ]; then
  alembic -c /app/packages/db/nexus_db/alembic.ini upgrade head || true
fi

if [ "$#" -gt 0 ] && [ "${1#-}" = "$1" ]; then
  exec "$@"
fi

exec uvicorn nexus_api.main:app --host 0.0.0.0 --port "${PORT:-8000}" --workers "${WORKERS:-2}" "$@"
