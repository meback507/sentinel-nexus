# Sentinel Nexus — ML-Guided AppSec Platform

Sentinel Nexus is a unified Application Security, Variant Discovery, and Threat-Modeling platform combining:

- **Multi-Engine Static, Container, Git History & AI-BOM Scanning (`S0–S3`):** Multi-language SAST (Python, JS/TS, Java, Go/C, MISRA starter packs), High-Entropy & **Git Commit-History (`git log -p`) Secret Scanning**, AST & JS/TS call-graph **SCA Reachability (`REACHABLE` / `DORMANT`)**, **OCI Container / OS Layer scanning** (Trivy/Grype JSON + `dpkg/status`), IaC (Dockerfile/K8s/Terraform), OpenAPI specs, **AI-BOM / Pickle Weight / RAG Ingestion Guards**, and **Cross-File Interprocedural CPG analysis** (Python/JS/TS/Go/Java AST/CPG + optional Joern container).
- **Variant Discovery & Zero-Day Blast Radius (`S4`):** 3-tier variant matching (**T1** Winnowing / **T2** AST Flow / **T3** 768-dim Ollama/OpenAI/hashed AST embeddings + PostgreSQL `pgvector` HNSW search), org-wide CISA KEV blast-radius sweeps, and auto-promoted/retired learned rules.
- **ML Feedback Loop, Live MLflow + MinIO Sync & Bayesian Risk (`S5–S6`, Diagram 06):** Calibrated false-positive classifier (`NexusFPModel`) with Safety Guard protection for Critical/Secrets/KEV findings, **Contrastive Embedding Fine-Tuning (`code_embedding_adapter`)**, **MLflow + MinIO/S3 Model Sync**, **Scheduled Auto-Retraining** + shadow promotion gates, **EPSS + CVSS + CISA KEV + Runtime Reachability** composite quadrants (`ACT_NOW`, `CRITICAL_PATCH`, `OPPORTUNISTIC`, `ROUTINE`), **Code-to-Cloud + CSPM CNAPP Attack Paths**, **Bayesian Breach Forecaster**, and **Developer Security Scorecard** (MTTR, SLA compliance, auto-fix rate, CWE micro-lessons).
- **Verified Auto-Fix, OpenAPI/HAR/DOM DAST, Policy-as-Code & ThreatGate (`S7–S8`):** Verification-gated patch synthesis (`NexusFixer`) with unit-test sandbox verification, **Cross-Repo Remediation Campaign Orchestrator**, **Live GitHub PR / GitLab MR & Check Run dispatch**, **Linear GraphQL / Jira / Zammad issue tracking**, **Policy-as-Code (`.sentinel-policy.yaml`) + Time-Bound Waivers**, **Scheduled SLA & MTTR Digests**, **Kubernetes ValidatingAdmissionWebhook + Sigstore Cosign & DSSE-Signed SLSA/OpenVEX Attestations**, **Authenticated HAR Replay (BOLA/BFLA/CSRF) & Browser DOM DAST**, **Live Falco / Tetragon eBPF Kubernetes Telemetry DaemonSet**, ModSecurity/Nginx/Envoy virtual patches, and **Ed25519 cryptographic ThreatGate sign-off seals**.
- **Enterprise Auth, Webhooks & Developer Surfaces:** Fail-closed JWT, **Scoped Service / CI API Tokens (`nxp_...`)**, **WebAuthn / FIDO2 Hardware Passkeys**, **SCIM 2.0 Directory Group → Project RBAC Sync**, **TOTP MFA**, **RS256 OIDC JWKS SSO**, **SAML 2.0 SSO + XXE-Hardened IdP XML Metadata Auto-Import**, multi-tenant **RBAC + RLS** (`admin`, `secops`, `developer`, `auditor`), **GitHub/GitLab Webhook Auto-Discovery & Incremental Scan Triggers**, inbound webhook delivery audit history, SSE-streaming Security Copilot, **`/projects/` Repository Console**, **VS Code / Cursor / Antigravity `.vsix` extension** (gutter taint traces, `Ctrl+.` NexusFixer fixes, `onWillSave` guard, Workspace Trust Score & Git `pre-push` hook), **MCP Server** (`apps/mcp`), and **CLI** (`apps/cli`, including `--diff <base_ref> --fail-on`).

---

## Monorepo Layout

```text
apps/
  api/            # FastAPI v1 server (/api/v1/*), JWT/nxp_ API tokens, TOTP/OIDC/SAML SSO, K8s Admission, WS scan + SSE Copilot
  worker/         # Celery S0–S8 scan pipeline, cross-file CPG, Intel/KEV, SLA Digest & ML Auto-Retrain schedulers
  web/            # Next.js 15 + React 19 + Tailwind Cartographer Workbench (17 pages / 20 static routes)
  ide-vscode/     # VS Code / Cursor / Antigravity extension (.vsix) with gutter taint traces & Ctrl+. quick-fixes
  mcp/            # MCP JSON-RPC 2.0 server (`scan_diff`, `taint_check`, `verify_patch`, `check_package_hallucination`, `virtual_patch`)
  cli/            # Typer CLI (`scan --diff --fail-on`, `fix`, `hook`, `threat-model`, `threat-graph`, `verify-pr`, `admin`)
packages/
  core/           # Protocol contracts, Pydantic v2 domain models, EventBus, security settings
  db/             # SQLAlchemy 2 models, Alembic (`0001_initial_rls_schema` + pgvector HNSW), Postgres RLS & SQLite store (incl. api_tokens, policy_waivers)
  ingest/         # Hardened shallow Git clone + symlink/size workspace hygiene guard
  parse/          # AST normalizer, tree_sitter probe, CrossFileCPGAnalyzer / JoernClient, CodeSlice & fingerprints
  detectors/      # SAST, AST SCA + OCI Image Scanner, Git-History Secrets, IaC, OpenAPI DAST, AI-BOM/LLM Guard, ThreatGate, CSPM/AttackPath plugins
  rules/          # YAML rule schema/validator, SonarQube RSPEC rules, NL rule synthesizer
  variants/       # T1/T2/T3 code variant search, 768-dim code embeddings, learned rule induction
  ml/             # FP feature extractor, isotonic calibration, embedding adapter trainer, shadow gates, MLflow + MinIO/S3 SigV4 sync
  llm/            # Multi-provider LLMGateway (`ollama`, `vllm`, `openai`, `anthropic`, `gemini`), SSE streaming, SecretRedactor, Copilot
  risk/           # Composite Risk Scorer, EPSS + CISA KEV sync, Bayesian Incident Forecaster
  fix/            # Patch synthesis, sandbox test verification gate, GitHub PR & GitLab MR dispatch
  integrations/   # Linear GraphQL / Jira / Zammad sync, signed GitHub/GitLab/ChatOps webhooks, Vault KMS, PolicyAsCodeParser & Waivers
  reports/        # SARIF, OpenVEX, SPDX, CycloneDX SBOM & drift, SLA/MTTR Digest Reporter, Compliance Crosswalk, HTML/CSV/PDF
rules/            # Built-in SAST, MISRA, ISO-26262, and SonarQube starter rule packs
eval/             # Offline precision/recall & calibration harness (`python -m eval.harness`)
deploy/           # Postgres pgvector + Redis + MinIO + MLflow + Joern + NGINX TLS compose stack & Helm charts (incl. ValidatingWebhookConfiguration)
```

---

## Quickstart 1: Single-Container Docker (Recommended)

Run the API + prebuilt Next.js Web UI together on `http://localhost:8000`:

```bash
docker compose up --build
```

*(Pass `--build` after pulling changes or editing source files. On Windows, copy `.env.example` to `.env` if customizing production secrets, LLM keys, OIDC/SAML SSO, webhook secrets, MLflow/S3, or GitHub/GitLab/Linear tokens.)*

### Production Full Stack (PostgreSQL `pgvector` + Redis + MinIO + MLflow + Joern + NGINX TLS)

```bash
cp .env.example .env
# Edit .env with strong POSTGRES_PASSWORD, MINIO_ROOT_PASSWORD, JWT_SECRET, KMS_MASTER_KEY
docker compose -f deploy/docker-compose.yml up -d --build
# Optional deep Joern CPG container:
docker compose -f deploy/docker-compose.yml --profile deep-cpg up -d
# Optional NGINX TLS gateway (place tls.crt & tls.key in deploy/certs/):
docker compose -f deploy/docker-compose.yml --profile tls up -d
```

---

## Quickstart 2: Using the Web UI (`http://localhost:8000`)

1. **First-Time Admin Setup & Enterprise SSO (`/login/`):** Bootstrap your initial organization admin account, verify 6-digit TOTP MFA, or sign in via **OIDC** or **SAML 2.0**.
2. **Manage Repositories & Live Scans (`/projects/` & `+ Add Git / Project`):** Click **`+ Add Git / Project`** in the header or open **`/projects/`** to manage Git URLs, branches, exposure tiers, LLM policies, project memories, and live WebSocket `S0–S8` scan stage progress.
3. **Connect an LLM, Passkeys, SCIM 2.0, TOTP & SAML IdP (`/settings/` & `/login/`):**
   - Configure **Ollama**, **vLLM**, **OpenAI**, **Anthropic Claude**, or **Google Gemini**, click **Test Connection**, and click **Save & Activate LLM**.
   - Issue **Scoped Service / CI API Tokens (`nxp_...`)**, enroll **WebAuthn / FIDO2 Passkeys** & **TOTP MFA**, sync **SCIM 2.0 IdP Groups**, or import **SAML 2.0 IdP Metadata XML / URL**.
   - Use **Propose fix** on **`/findings/`**, **Cross-Repo Remediation Campaigns** on **`/fixes/`**, or the SSE-streaming **Copilot** drawer / **`/copilot/`** page.
4. **Policy-as-Code, Cosign/SLSA VEX, HAR/DOM DAST, Falco eBPF & K8s Admission (`/compliance/`, `/supply-chain/` & `/integrations/`):**
   - Edit `.sentinel-policy.yaml` rules, issue/revoke **Time-Bound Waivers** (also available directly on **`/findings/`** via **Waive (14d)**), and preview or dispatch **Scheduled SLA & MTTR Digests** in **`/compliance/`**.
   - Verify **Sigstore Cosign** signatures and mint **Ed25519 DSSE-signed SLSA v1.0 + OpenVEX** bundles in **`/supply-chain/`**.
   - Run **Authenticated HAR Replay & DOM DAST**, ingest **Falco/Tetragon eBPF telemetry**, toggle webhook auto-scan, simulate **Kubernetes `ValidatingAdmissionWebhook`**, or click **Download IDE Plugin (`.vsix`)** in **`/integrations/`**.
5. **ML Governance & Auto-Retrain (`/models/`):** Trigger all 4 training jobs (`fp_classifier`, `incident_forecaster`, `variant_blend`, `code_embedding_adapter`), monitor MLflow + MinIO artifact sync, and configure scheduled **Auto-Retrain** intervals.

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
3. **Run CLI scans (including `--diff` baseline gating) & ThreatGate verification:**
   ```bash
   python -m nexus_cli.main scan . --format table
   python -m nexus_cli.main scan . --diff origin/main --fail-on ACT_NOW --fail-on-gate
   python -m nexus_cli.main verify-pr
   ```
4. **Run static checks, tests & offline evaluation harness:**
   ```bash
   python -m ruff check packages apps eval tests --select E9,F821,F822,F823,F811
   pytest tests/ -v
   python -m eval.harness
   ```
