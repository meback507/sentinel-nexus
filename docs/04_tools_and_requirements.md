# Tools, tech stack and requirements

> Commercial-tool research, technology decisions, machine and runtime requirements, environment variables.
> Part of the Sentinel Nexus blueprint. Full context: `00_FULL_BUILD_SPEC.md`.

## 2. Research summary: what commercial tools offer

Research performed Dec 2026 from public vendor and third-party comparison pages. **Numbers below are vendor or blog claims, not independently verified** — use them as design targets, not facts.

| Vendor / tool | Notable capabilities we should match or beat | Gap we exploit |
|---|---|---|
| **Snyk Code (DeepCode AI)** | Hybrid symbolic + ML SAST, IDE real-time feedback, *Agent Fix* auto-fix (claims ~80% accuracy) | Closed, fixes only its own findings, no user-visible variant logic |
| **Semgrep (OSS + Assistant/Multimodal)** | Readable rule engine, AI triage with written rationale, per-project *Memories* (persisted triage instructions), AI fix PRs; claims 20-40% FP reduction | Pattern-only detection; no learned similarity; no incident forecast |
| **Checkmarx One** | 35+ languages, incremental scans, AI agents for triage/fix, ASPM, "best fix location" | Enterprise-priced, heavy |
| **Veracode (Fix)** | Binary analysis, RAG over curated remediation data, FedRAMP posture | Cloud-only, slow scans |
| **GitHub Advanced Security (CodeQL + Copilot Autofix)** | Deep dataflow queries, native PR experience, multi-repo variant analysis | GitHub-centric; CodeQL licensing limits commercial use on private code (verify) |
| **ZeroPath / Corgea / Endor Labs / DryRun** | LLM-native detection (business logic, authz flaws), natural-language rules, multi-agent triage, fix PRs on other scanners' findings | Young products; limited compliance depth |
| **Apiiro / Cycode / OX / Legit / ArmorCode (ASPM)** | Risk graph linking code, pipeline, people, runtime; material-change detection; reachability; shadow-AI detection; 100+ connectors | Aggregators; shallow native analysis |
| **FIRST EPSS** | Daily ML exploit-probability for CVEs (gradient-boosted trees, ~2,850 features in v5) | CVE-only; does not score *custom code* flaws |

### 2.1 Features to adopt (the "must-have parity" list)
1. Hybrid detection (rules + dataflow + LLM) — Snyk/Checkmarx/ZeroPath.
2. AI triage with **written rationale** and **persisted per-project memory** — Semgrep.
3. Auto-fix as PR with re-verification — Snyk/Veracode/Corgea.
4. Natural-language custom rules, validated before activation — ZeroPath/Semgrep.
5. Reachability analysis for dependencies and code paths — Cycode/Endor/Apiiro.
6. Risk graph + material-change detection (what changed in this PR that alters risk) — Apiiro.
7. Incremental/diff scanning for PR speed — Checkmarx.
8. SBOM/VEX/SLSA outputs and compliance mapping — baseline repo already has this.
9. AI-generated-code governance (flag AI-authored code, scan prompts/agent configs) — ASPM trend.
10. Developer surfaces: IDE, CLI/pre-commit, PR comments, chat copilot.

### 2.2 Where Sentinel Nexus goes beyond the market
1. **Variant Engine** with three tiers and *rule induction* (confirmed finding becomes a validated generalized rule).
2. **Closed-loop learning**: every triage action trains the FP model and the forecast model; models are versioned, calibrated, and shadow-tested before enforcement.
3. **Forecast for first-party code**, not just CVEs, with explainable factors and honest uncertainty.
4. **Fix verification gate**: a patch is only offered when it passes re-scan (finding gone, no new findings) and optional tests.
5. **Offline-first**: full functionality with local LLM and local embeddings.

## 3. Technology decisions

Choose these unless an ADR overrides. Versions are minimums; pin exact versions in lockfiles. **Verify every dependency's license before shipping a commercial build** (notably CodeQL, Semgrep community rules, and any model weights).

| Layer | Choice | Why |
|---|---|---|
| Backend language | **Python 3.12** | Continuity with baseline repo, best ML ecosystem |
| API framework | **FastAPI** + Pydantic v2, Uvicorn/Gunicorn | Typed contracts, OpenAPI for free |
| ORM / migrations | SQLAlchemy 2 (async) + Alembic | Standard |
| Primary DB | **PostgreSQL 16** with **Row-Level Security** | Replaces SQLite: concurrency, RLS enforces project/author isolation in the database, not just in code |
| Vector store | **pgvector** (HNSW index) | One datastore for embeddings; avoid extra service in v1 |
| Queue / workers | **Redis 7 + Celery** (or Dramatiq) | Scans must never run in the request path |
| Object storage | S3-compatible (**MinIO** self-hosted) | SBOMs, reports, CPG exports, model artifacts |
| Code parsing | **tree-sitter** (many languages) | Fast, incremental, uniform AST |
| Code property graph | **Joern** (Apache-2.0) run as a sandboxed worker | Dataflow/taint, slicing for LLM context |
| Rule engine | **Semgrep CE** engine invoked as a subprocess + our own rule format that compiles to Semgrep YAML | Reuse mature matching; avoid reinventing |
| SCA data | OSV.dev, NVD, GitHub Advisory DB, CISA KEV, FIRST EPSS (store model version) | Open data sources |
| Secrets | gitleaks-style regex + entropy + ML verifier | Baseline feature kept |
| IaC / container | Checkov-style policy checks in our engine; Syft/Grype or Trivy as optional adapters | Don't rebuild package inventory |
| Embeddings | Local: **UniXcoder** or **CodeT5+ 110M embedding** (PyTorch/ONNX). Optional: hosted code-embedding API | Offline-capable |
| Classical ML | **LightGBM** (FP classifier), **scikit-learn** (calibration, clustering), **SHAP** (explanations), **lifelines** (time-to-incident survival model) | Strong on tabular, explainable |
| Model registry | **MLflow** (tracking + registry) | Versioning, shadow vs. active |
| LLM gateway | In-house thin adapter (or LiteLLM) supporting **Anthropic, OpenAI, Gemini, Ollama/vLLM** | Provider-agnostic, offline fallback |
| LLM output | JSON-schema constrained / tool-call outputs, validated by Pydantic | No free-text parsing |
| Frontend | **Next.js 15 (App Router) + React 19 + TypeScript** | Modern, SSR-capable |
| UI kit | **Tailwind CSS + shadcn/ui (Radix)**, **TanStack Query/Table**, **Recharts**, **React Flow** (graphs, DFD, attack paths), **Monaco** (code + diff) | Accessible, fast to build |
| Auth | **OIDC** (Keycloak/Authentik/any IdP) + local admin bootstrap; JWT short-lived + refresh | No home-grown auth |
| Authorization | RBAC roles + **project membership + author scope** enforced by Postgres RLS and a single policy module | One enforcement point |
| IDE extension | VS Code extension (TypeScript) using the public REST API + LSP-style diagnostics | Reuse baseline idea |
| CLI | Python `typer` app: `nexus scan`, `nexus hook install`, `nexus fix` | Pre-commit + CI |
| Observability | **OpenTelemetry**, Prometheus, Grafana, structured JSON logs | Ops |
| Packaging | Docker, Docker Compose (dev/small prod), **Helm chart** (K8s) | Deployment |
| Sandboxing | Rootless containers, optional **gVisor**; no network egress except allow-list | Scanning untrusted repos |
| CI | GitHub Actions: lint, type-check, tests, SBOM, image scan, SLSA provenance | Dogfood |
| Lint/type | Ruff, mypy (strict), ESLint, tsc | Quality floor |
| Testing | pytest, hypothesis, Testcontainers, Playwright (UI) | Reliability |

### 3.1 Why not keep SQLite + single process
SQLite plus two Uvicorn workers serializes writes and runs scans near the request path. Authorization is enforced per endpoint, so one missed check leaks data. Postgres RLS + a job queue fixes both structurally.

## 18. Requirements to build and run

### 18.1 Developer machine
- Linux/macOS/WSL2, **Docker 25+ with Compose v2**, Git 2.40+
- **Python 3.12**, `uv` (or Poetry), **Node 22 LTS + pnpm 9**
- Java 21 (for Joern), Semgrep CE (pip), tree-sitter grammars (built by `scripts/build_grammars.sh`)
- 16 GB RAM minimum (32 GB recommended with local LLM), 50 GB disk
- Optional GPU (≥ 12 GB VRAM) for local LLM/embeddings; otherwise CPU embeddings via ONNX

### 18.2 Runtime services (Compose)
`postgres:16` (+pgvector), `redis:7`, `minio`, `mlflow`, `api`, `worker` (scale N), `web`, optional `ollama` or `vllm`, optional `keycloak`, `otel-collector`, `prometheus`, `grafana`.

### 18.3 Environment variables (`.env.example`)
```
APP_ENV=development|production
DATABASE_URL=postgresql+asyncpg://nexus:***@postgres:5432/nexus
REDIS_URL=redis://redis:6379/0
S3_ENDPOINT=http://minio:9000      S3_BUCKET=nexus      S3_ACCESS_KEY=***   S3_SECRET_KEY=***
OIDC_ISSUER=...  OIDC_CLIENT_ID=...  OIDC_CLIENT_SECRET=***   # or LOCAL_ADMIN_BOOTSTRAP_TOKEN=***
KMS_PROVIDER=local|vault|aws   MASTER_KEY_REF=...              # envelope encryption
LLM_DEFAULT_PROVIDER=ollama|anthropic|openai|gemini
LLM_ENDPOINT=http://ollama:11434   LLM_MODEL=...   LLM_API_KEY=***
LLM_MONTHLY_BUDGET_USD=...         LLM_REDACT_SECRETS=true
EMBEDDING_MODEL=unixcoder|codet5p-110m-embedding    EMBEDDING_DEVICE=cpu|cuda
WORKSPACE_ROOT=/var/lib/nexus/workspaces   MAX_REPO_MB=500   SCAN_TIMEOUT_S=1800
THREAT_INTEL_SYNC_CRON=0 3 * * *
MLFLOW_TRACKING_URI=http://mlflow:5000
```

### 18.4 Key Python dependencies (pin exact versions)
`fastapi`, `pydantic>=2`, `sqlalchemy[asyncio]>=2`, `alembic`, `asyncpg`, `celery[redis]`, `redis`, `httpx`, `typer`, `tree-sitter` + language grammars, `semgrep`, `pgvector`, `torch` (or `onnxruntime`), `transformers`, `lightgbm`, `scikit-learn`, `shap`, `lifelines`, `mlflow`, `networkx`, `pyyaml`, `jinja2`, `cyclonedx-python-lib`, `opentelemetry-*`, `cryptography`, `authlib`, `pytest`, `hypothesis`, `testcontainers`, `ruff`, `mypy`.
Frontend: `next`, `react`, `typescript`, `tailwindcss`, `@radix-ui/*` (via shadcn/ui), `@tanstack/react-query`, `@tanstack/react-table`, `recharts`, `reactflow`, `@monaco-editor/react`, `zod`, `playwright`.
