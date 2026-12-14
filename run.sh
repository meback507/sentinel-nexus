#!/usr/bin/env bash
set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

echo "============================================================"
echo " Sentinel Nexus - ML-Guided AppSec Platform                 "
echo "============================================================"

if [ -f ".env" ]; then
    set -a
    source .env
    set +a
fi

export PYTHONPATH="packages/core:packages/db:packages/ingest:packages/parse:packages/detectors:packages/rules:packages/variants:packages/ml:packages/llm:packages/risk:packages/fix:packages/integrations:packages/reports:apps/api:apps/worker:apps/cli:apps/mcp:${PYTHONPATH:-}"
exec .venv/bin/uvicorn nexus_api.main:app --host 127.0.0.1 --port 8000 --reload
