# Sentinel Nexus — ML-Guided AppSec Platform

Sentinel Nexus is a modular AppSec & Threat-Modeling platform uniting multi-engine static/supply-chain detection, **three-tier code variant discovery (T1 Winnowing / T2 AST Flow / T3 Vector Embeddings)**, **calibrated false-positive reduction & evidence-grounded LLM triage**, **EPSS + CISA KEV + Bayesian breach forecasting**, **verification-gated remediation patches**, and **Ed25519-sealed ThreatGate modeling**.

## Monorepo Layout

```text
apps/
  api/            # FastAPI v1 server (/api/v1/*), JWT + RBAC/RLS enforcement, /metrics
  worker/         # Celery S0–S8 scan pipeline, SSE events & threat-intel scheduler
  web/            # Next.js 15 + React 19 + Tailwind Cartographer Workbench (W1–W8)
  cli/            # Typer `nexus` & `threatgate` CLI
  ide-vscode/     # VS Code extension synced with Sentinel Nexus
packages/
  core/           # Protocol contracts, Pydantic domain models, EventBus, settings, secret-masking logs
  db/             # SQLAlchemy 2 models, Alembic migrations, Postgres RLS + SQLite compat store
  ingest/         # Hardened shallow Git clone + symlink/size workspace guard
  parse/          # AST token normalization, stable finding fingerprints, CodeSlice + evidence validation
  detectors/      # SAST, SCA, Secrets, IaC, OpenAPI, LLM Guard, ThreatGate, DAST/RASP/Playground plugins
  rules/          # YAML rule schema/validator, 73 SonarQube RSPEC DB, NL Rule Synthesizer
  variants/       # T1/T2/T3 code variant search + LLM rule induction
  ml/             # FP feature extractor, calibrated logistic/prior model, policy safety guard, model registry
  llm/            # Policy/budget/circuit-breaker LLMGateway, secret redactor, Security Copilot
  risk/           # Composite Risk Scorer (Section 12.2), EPSS version tracker, Incident Forecaster
  fix/            # Patch synthesis, verification-gate sandbox re-scan, PR generator
  integrations/   # Jira, Linear, Zammad connectors, HMAC/replay webhooks, Vault envelope encryption, QualityGate
  reports/        # SARIF 2.1.0, CycloneDX SBOM & drift, 13 compliance frameworks, hash-chained audit logs
rules/            # Starter & legacy security rule packs (Python, MISRA C:2012, ISO-26262)
eval/             # Offline evaluation harness (`python -m eval.harness`)
deploy/           # Rootless Dockerfiles, docker-compose (pgvector/redis/minio/mlflow), Helm chart
docs/decisions/   # Architecture Decision Records (ADRs)
```

## Quickstart (Local Development)

1. Activate environment & install dependencies:
   ```bash
   python -m pip install -r requirements.txt
   ```
2. Bootstrap an initial admin account explicitly (no default passwords exist):
   ```bash
   PYTHONPATH="packages/core;packages/db;..." python -m nexus_cli.main admin bootstrap
   ```
3. Run the API & Workbench:
   ```bash
   uvicorn nexus_api.main:app --host 127.0.0.1 --port 8000
   ```
4. Run scans & ThreatGate checks via CLI:
   ```bash
   python -m nexus_cli.main scan . --format table
   python -m nexus_cli.main verify-pr
   ```
5. Run tests & offline evaluation:
   ```bash
   pytest tests/ -v
   python -m eval.harness
   ```
