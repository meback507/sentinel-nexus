# Changelog

## [2.0.0-alpha] - 2026-12-11
### Restructured
- Reorganized `sentinal-scanner-main` monolith into the Sentinel Nexus monorepo layout (`apps/`, `packages/`, `rules/`, `eval/`, `deploy/`, `docs/`).
- Defined typed `Protocol` contracts and normalized `Finding` models in `packages/core/nexus_core/`.
- Preserved and modularized all existing scanners (`SASTEngine`, `SCAEngine`, `SecretScanner`, `IaCEngine`, `APISecEngine`, `LLMSecurityScanner`, `ContainerOSScanner`), `ThreatGate` (Ed25519 seals + STRIDE + DFD + Delta + test generation), compliance/exporters, prioritizers, rule engine, integrations, CLI, and VS Code extension.
- Added SQLAlchemy + PostgreSQL/pgvector + RLS schemas and Alembic migrations in `packages/db`, alongside hardened SQLite compatibility store.
- Added scaffolded Sentinel Nexus differentiators: `packages/variants` (T1/T2/T3 + rule induction), `packages/ml` (FP classifier + calibration + shadow registry), `packages/llm` (redaction + budgets + cache + prompt templates), `packages/risk` (incident forecaster + versioned EPSS), `packages/fix` (patch + verification gate), `packages/ingest`, `packages/parse`, `apps/worker` (S0-S8 pipeline), `apps/cli` (`nexus` Typer CLI), and `apps/web` (Next.js App Router workbench W1-W8).
- Hardened authentication and container configuration: removed default `admin/admin` credentials, removed unauthenticated admin fallback and unsigned JWT bypass, added random per-user PBKDF2 salts, and configured rootless Dockerfiles.
