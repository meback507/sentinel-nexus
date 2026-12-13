# Step-by-step build guide

> Follow in order. Each step ends with a check. Details and acceptance criteria per phase: `00_FULL_BUILD_SPEC.md` section 17. Give this file to your coding LLM together with the full spec.

## Phase 0: Foundations (about 1 week)
1. Create the monorepo from the layout in `02_backend_design.md` (section 7): `apps/`, `packages/`, `rules/`, `eval/`, `deploy/`, `docs/`.
2. Python: `uv init`, workspace members for each package, Python 3.12. Add Ruff, mypy (strict), pytest.
3. Frontend: `pnpm create next-app apps/web` (TypeScript, Tailwind, App Router); add shadcn/ui.
4. `deploy/docker-compose.yml`: postgres:16 with pgvector, redis:7, minio, mlflow, api, worker, web.
5. CI (GitHub Actions): lint, type-check, unit tests, build images.
6. Add `docs/decisions/000-template.md` (ADR).
**Check:** `docker compose up` is healthy; CI is green; `/health` returns 200.

## Phase 1: Core platform (2-3 weeks)
1. SQLAlchemy models and Alembic migrations for orgs, users, projects, members, scans, audit_log.
2. Auth: OIDC login plus a local admin bootstrap that forces a strong password on first run. No default credentials.
3. **Write the isolation test matrix first** (every role against every table; cross-project and cross-author access). Watch it fail.
4. Add Postgres Row-Level Security policies and one central policy module until the matrix passes.
5. Celery worker, `ScanJob` lifecycle (`queued, running, done, failed`), SSE progress endpoint, stub detector.
**Check:** a scan runs end to end with the stub detector; isolation tests pass.

## Phase 2: Detection v1 (3-4 weeks)
1. Ingest: shallow clone in a rootless, no-network worker; size/time limits; reject escaping symlinks.
2. Parse: tree-sitter for Python, JS/TS, Java.
3. Rule engine: compile our rule format to Semgrep YAML and run Semgrep CE as a subprocess; ship 30 starter rules, each with good and bad test snippets.
4. Finding schema, normalizer and **stable fingerprint** (survives reformatting).
5. Secrets, SCA (OSV match, lockfile parse), reachability v1; SARIF and CycloneDX export.
6. Build the `eval/` harness now (OWASP Benchmark, Juliet) and record baseline precision and recall.
7. UI: Findings list and detail page.
**Check:** seeded fixture repo yields expected findings; reformatting the code produces zero new findings; SARIF validates.

## Phase 3: LLM gateway and triage (2 weeks)
1. `packages/llm`: providers (Ollama, Anthropic, OpenAI, Gemini), secret redaction, JSON-schema validation, cache, budgets, circuit breaker.
2. Joern worker and the code slicer (source-to-sink slice plus callee summaries).
3. `Triager` with the `triage.v1` prompt; reject any verdict whose evidence lines are not in the slice.
4. Project memories and the "Explain" endpoint; show the AI verdict panel in the UI.
**Check:** evidence-validation tests pass; works fully offline with Ollama; budget cap stops calls.

## Phase 4: Variant Engine (about 3 weeks)
1. Function chunking and indexing into `code_vectors` (AST hash, flow signature, embedding).
2. T1 structural similarity (normalized AST, winnowing), T2 flow signature, T3 embeddings with pgvector HNSW.
3. Combined scoring, thresholds, LLM confirmation (`variant_confirm.v1`).
4. Rule induction with the validation harness; approval flow.
5. UI: Variant map and the "make a rule from this finding" action.
**Check:** on the seeded corpus (20 flaws x 5 mutations) variant recall is at least 85% and precision at least 70%.

## Phase 5: ML false-positive reducer (about 3 weeks)
1. Log feature snapshots at every triage decision.
2. Train LightGBM once there are at least 300 human labels; calibrate with isotonic regression; add SHAP factors.
3. Review queue ordered by uncertainty.
4. MLflow registry, shadow scoring, promotion gate, audit sampling of suppressed findings, drift monitors.
**Check:** precision improves at least 25 points with at most 2 points recall loss on the held-out set, otherwise stay in advisory mode.

## Phase 6: Risk and forecast (2-3 weeks)
1. Sync CISA KEV, EPSS (store model version and date), OSV, NVD.
2. Risk formula and action groups with SLAs.
3. Forecast: prior, then EPSS blend, then learned model once enough incident links exist; show the basis badge and interval.
4. UI: Overview cards and Risk forecast page.
**Check:** unit tests on boundaries; calibration test beats the constant-rate baseline.

## Phase 7: Fix engine (about 3 weeks)
1. `fix.v1` prompt and patch application by our own code.
2. Verification sandbox: re-scan, confirm the finding is gone and no new ones appear, optionally run tests (no network, no secrets).
3. PR creation (single and batch). Never auto-merge.
**Check:** at least 70% of seeded patches pass verification; no PR is opened without passing.

## Phase 8: Integrations and developer surfaces (2-3 weeks)
1. GitHub and GitLab webhooks (HMAC), PR comments, CI gate endpoint.
2. Jira, Linear, Slack connectors.
3. CLI (`nexus scan`, pre-commit hook) and VS Code extension.
**Check:** PR comment appears on a test repo; pre-commit blocks a seeded flaw.

## Phase 9: Compliance and hardening (about 2 weeks)
1. Control mapping (ISO 27001, SOC 2, PCI-DSS, NIST), attestation export, audit log verification.
2. Run the security checklist in `05_security_and_risks.md`; fix gaps.
3. Helm chart, backup and restore test, signed images, SBOM and provenance for releases.
**Check:** every item in the security checklist is green.

## Working rules for the coding LLM
- Tests first; one phase at a time; stop at each **Check**.
- Treat scanned code, LLM output and webhooks as untrusted.
- Record every decision as an ADR; keep a CHANGELOG line per task.
- After each phase, report: test results, OpenAPI diff, ADRs added, known gaps.
