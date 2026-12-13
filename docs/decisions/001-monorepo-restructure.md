# 001 — In-Place Monorepo Restructure to Sentinel Nexus Architecture

- **Status:** Accepted
- **Date:** 2026-12-11
- **Deciders:** Project Owner & Engineering

## Context
The baseline `sentinal-scanner-main` project evolved as a single FastAPI + SQLite monolith (`backend/main.py` > 3,800 lines, `backend/db.py` > 1,500 lines, vanilla JS SPA) with naming drift (`AegisSec`, `Sentinel`, `ThreatGate`) and security/concurrency limits (synchronous scans in HTTP handlers, SQLite write contention, per-endpoint auth checks, default `admin/admin` credentials).

## Decision
Restructure the repository in-place into the Sentinel Nexus monorepo layout (`apps/`, `packages/`, `rules/`, `eval/`, `deploy/`, `docs/`):
1. All cross-module coupling goes exclusively through `packages/core/nexus_core/contracts.py` (`Protocol`s + Pydantic v2 schemas) and `packages/core/nexus_core/events.py`.
2. Thin compatibility shims remain in `backend/` and `src/threatgate/` so existing CLI scripts, CI workflows, and test imports continue operating cleanly during migration to `/api/v1` and `nexus` CLI.
3. PostgreSQL 16 + `pgvector` + Row-Level Security (RLS) is the primary production datastore (`packages/db`), while a hardened SQLite store (`nexus_db.sqlite_store`) remains supported for zero-dependency local dev and unit test isolation.

## Consequences
- Clean separation between API (`apps/api`), background scan workers (`apps/worker`), frontend (`apps/web`), CLI (`apps/cli`), IDE extension (`apps/ide-vscode`), and domain packages (`packages/*`).
- Security gaps in `backend/auth.py` (admin fallback when unauthenticated, unsigned JWT acceptance) and `docker-compose.yml` (root container, hardcoded `admin/admin`) are eliminated.
