# Sentinel Nexus - Cloud & Docker Production Dockerfile
# Multi-stage build: compiles apps/web Next.js UI + packages full Python monorepo runtime.

FROM node:22-alpine AS web-builder
WORKDIR /web
COPY apps/web/package*.json ./
RUN npm ci --no-audit --no-fund
COPY apps/web/ ./
RUN npm run build

FROM python:3.12-slim

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PORT=8000 \
    SENTINEL_DB_PATH=/app/data/sentinel.db \
    PYTHONPATH="/app/packages/core:/app/packages/db:/app/packages/ingest:/app/packages/parse:/app/packages/detectors:/app/packages/rules:/app/packages/variants:/app/packages/ml:/app/packages/llm:/app/packages/risk:/app/packages/fix:/app/packages/integrations:/app/packages/reports:/app/apps/api:/app/apps/worker:/app/apps/cli:/app/apps/mcp:/app"

RUN apt-get update && apt-get install -y --no-install-recommends \
    git \
    curl \
    ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --gid 10001 nexus \
    && useradd --uid 10001 --gid nexus --shell /usr/sbin/nologin --create-home nexus

WORKDIR /app

# Install Python dependencies first for layer caching
COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

# Copy Sentinel Nexus monorepo packages, apps, rules, and built Web UI
COPY packages/ ./packages/
COPY apps/ ./apps/
COPY rules/ ./rules/
COPY src/ ./src/
COPY --from=web-builder /web/out ./apps/web/out
COPY docker-entrypoint.sh /app/docker-entrypoint.sh
RUN chmod +x /app/docker-entrypoint.sh \
    && mkdir -p /app/data /app/reports /app/workspaces \
    && chown -R nexus:nexus /app

USER 10001:10001

EXPOSE 8000

HEALTHCHECK --interval=20s --timeout=5s --start-period=15s --retries=3 \
    CMD curl -f http://127.0.0.1:${PORT:-8000}/api/health || exit 1

ENTRYPOINT ["/app/docker-entrypoint.sh"]
CMD []
