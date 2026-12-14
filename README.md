# Sentinel Nexus — ML-Guided AppSec Platform

Sentinel Nexus is a unified Application Security, Variant Discovery, and Threat-Modeling platform combining:

- **Multi-Engine Static, Container & API Scanning (`S0–S3`):** Multi-language SAST (Python, JS/TS, Java, Go/C, MISRA starter packs), High-Entropy Secrets, SCA (`requirements.txt`, `package-lock.json`, `pom.xml`, `go.mod`, `Cargo.toml`), **OCI Container / OS Layer scanning** (Trivy/Grype JSON + `dpkg/status`), IaC (Dockerfile/K8s/Terraform), OpenAPI specs, LLM Prompt/Semantic Guardrails, and **Cross-File Interprocedural CPG analysis** (local AST/CPG analyzer + optional Joern container).
- **Variant Discovery & Zero-Day Blast Radius (`S4`):** 3-tier variant matching (**T1** Winnowing / **T2** AST Flow / **T3** 768-dim Ollama/OpenAI/hashed AST embeddings + PostgreSQL `pgvector` HNSW search), org-wide CISA KEV blast-radius sweeps, and auto-promoted/retired learned rules.
- **ML Triage, Bayesian Risk Forecasting & Scorecard (`S5–S6`):** Calibrated false-positive probabilities (`NexusFPModel`) with Safety Guard protection for Critical/Secrets/KEV findings, shadow model promotion gates, **EPSS + CVSS + CISA KEV + Runtime Reachability** composite quadrants (`ACT_NOW`, `CRITICAL_PATCH`, `OPPORTUNISTIC`, `ROUTINE`), **Code-to-Cloud CNAPP Attack Paths**, **Bayesian Breach Forecaster**, and **Developer Security Scorecard** (MTTR, SLA compliance, auto-fix rate, CWE micro-lessons).
- **Verified Auto-Fix, WAF Virtual Patching & ThreatGate (`S7–S8`):** Verification-gated patch synthesis (`NexusFixer`) with optional unit-test sandbox verification, live GitHub PR & Check Run dispatch (`auto_merged=False`), DAST + OTel/eBPF telemetry recalibration, ModSecurity/Nginx/Envoy virtual patches, and **Ed25519 cryptographic ThreatGate sign-off seals**.
- **Enterprise Auth, Webhooks & Developer Surfaces:** Fail-closed JWT, **RS256 OIDC JWKS SSO**, multi-tenant **RBAC + RLS** (`admin`, `secops`, `developer`, `auditor`), signed Slack/MS Teams interactive ChatOps cards, SLA escalation sweeps, Jira/Zammad syncing, **Next.js Cartographer Workbench**, **VS Code / Cursor / Antigravity `.vsix` extension**, **MCP Server** (`apps/mcp`), and **CLI** (`apps/cli`).

---

## Monorepo Layout

```text
apps/
  api/            # FastAPI v1 server (/api/v1/*), JWT + OIDC JWKS + RBAC/RLS, WebSocket scan stream, /metrics
  worker/         # Celery S0–S8 scan pipeline, cross-file CPG, Intel/KEV & SLA schedulers
  web/            # Next.js 15 + React 19 + Tailwind Cartographer Workbench (16 pages / 19 static routes)
  ide-vscode/     # VS Code / Cursor / Antigravity extension (.vsix) with gutter taint traces & Ctrl+. quick-fixes
  mcp/            # MCP JSON-RPC 2.0 server (`scan_diff`, `taint_check`, `verify_patch`, `check_package_hallucination`, `virtual_patch`)
  cli/            # Typer CLI (`scan`, `fix`, `hook`, `threat-model`, `threat-graph`, `verify-pr`, `admin`)
packages/
  core/           # Protocol contracts, Pydantic v2 domain models, EventBus, security settings
  db/             # SQLAlchemy 2 models, Alembic (`0001_initial_rls_schema` + pgvector HNSW), Postgres RLS & SQLite store
  ingest/         # Hardened shallow Git clone + symlink/size workspace hygiene guard
  parse/          # AST normalizer, tree_sitter probe, CrossFileCPGAnalyzer / JoernClient, CodeSlice & fingerprints
  detectors/      # SAST, SCA + OCI Image Scanner, Secrets, IaC, OpenAPI, LLM Guard, ThreatGate, DAST/RASP/CNAPP plugins
  rules/          # YAML rule schema/validator, SonarQube RSPEC rules, NL rule synthesizer
  variants/       # T1/T2/T3 code variant search, 768-dim code embeddings, learned rule induction
  ml/             # FP feature extractor, isotonic calibration, shadow evaluation, retraining jobs
  llm/            # Multi-provider LLMGateway (`ollama`, `vllm`, `openai`, `anthropic`, `gemini`), SSE streaming, SecretRedactor, Copilot
  risk/           # Composite Risk Scorer, EPSS + CISA KEV sync, Bayesian Incident Forecaster
  fix/            # Patch synthesis, sandbox test verification gate, GitHub PR & Check Run dispatch
  integrations/   # Jira/Zammad sync, signed GitHub/GitLab/ChatOps webhooks, Vault KMS cipher, QualityGate
  reports/        # SARIF, OpenVEX, SPDX, CycloneDX SBOM & drift, SonarQube generic issues, HTML, CSV, Markdown, PDF
rules/            # Built-in SAST, MISRA, ISO-26262, and SonarQube starter rule packs
eval/             # Offline precision/recall & calibration harness (`python -m eval.harness`)
deploy/           # Postgres pgvector + Redis + MinIO + MLflow + Joern compose stack & Helm charts
```

---

## Quickstart 1: Single-Container Docker (Recommended)

Run the API + prebuilt Next.js Web UI together on `http://localhost:8000`:

```bash
docker compose up --build
```

*(Pass `--build` after pulling changes or editing source files. On Windows, copy `.env.example` to `.env` if customizing production secrets, LLM keys, OIDC SSO, or GitHub tokens.)*

### Production Full Stack (PostgreSQL `pgvector` + Redis + Worker + Joern)

```bash
cp .env.example .env
# Edit .env with strong POSTGRES_PASSWORD, MINIO_ROOT_PASSWORD, JWT_SECRET, KMS_MASTER_KEY
docker compose -f deploy/docker-compose.yml up -d --build
# Optional deep Joern CPG container:
docker compose -f deploy/docker-compose.yml --profile deep-cpg up -d
```

---

## Quickstart 2: Using the Web UI (`http://localhost:8000`)

1. **First-Time Admin Setup (`/login/`):** Toggle initial admin bootstrap on the login screen to create your first organization admin account.
2. **Add Git Repositories & Scan (`+ Add Git / Project`):** Click **`+ Add Git / Project`** (or **`Scan now`**) in the top header bar → enter project name, Git URL (`https://github.com/org/repo.git`) or container path (`/app/workspaces/...`), branch, exposure, and optional private Git PAT (encrypted via Vault).
3. **Connect an LLM in the UI (`Settings`):** Go to **`/settings/`** → **LLM Remediation & Security Copilot Integration** → choose **Ollama**, **vLLM**, **OpenAI**, **Anthropic Claude**, or **Google Gemini**, enter model & key (for host Ollama from Docker use `http://host.docker.internal:11434/v1`), click **Test Connection**, and click **Save & Activate LLM**.
   - Use **Propose fix** on **`/findings/`**, **Generate patch diff** on **`/fixes/`**, or the **Copilot** drawer / **`/copilot/`** page to get AI-grounded remediation guidance and verified diffs.
4. **Download the IDE Plugin (`Integrations`):** Go to **`/integrations/`** → click **Download IDE Plugin (`.vsix`)** or install directly from [apps/ide-vscode/sentinel-appsec-ide-1.0.0.vsix](apps/ide-vscode/sentinel-appsec-ide-1.0.0.vsix):
   ```powershell
   code --install-extension apps/ide-vscode/sentinel-appsec-ide-1.0.0.vsix
   ```

---

## Quickstart 3: Local Python Development, MCP Server & CLI

1. **Install dependencies & run Web UI + API:**
   ```bash
   python -m pip install -r requirements.txt
   ./run.ps1   # Windows PowerShell (or ./run.sh on Linux/macOS)
   ```
2. **Start the AI Coding-Agent MCP Server (stdio JSON-RPC 2.0):**
   ```bash
   python -m nexus_mcp.server
   ```
   Exposes `scan_diff`, `taint_check`, `verify_patch`, `check_package_hallucination`, and `virtual_patch`.
3. **Run CLI scans & ThreatGate verification:**
   ```bash
   python -m nexus_cli.main scan . --format table
   python -m nexus_cli.main verify-pr
   ```
4. **Run static checks, tests & offline evaluation harness:**
   ```bash
   python -m ruff check packages apps eval tests --select E9,F821,F822,F823,F811
   pytest tests/ -v
   python -m eval.harness
   ```
