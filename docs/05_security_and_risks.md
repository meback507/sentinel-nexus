# Security requirements and risks

> Hardening requirements for the platform itself, plus open risks and decisions.
> Part of the Sentinel Nexus blueprint. Full context: `00_FULL_BUILD_SPEC.md`.

## 14. Security requirements (the scanner must itself be hardened)

Treat as **blocking** requirements; each has a test.

1. **No default credentials.** First boot requires setting an admin password or connecting an IdP; the container refuses to start in `APP_ENV=production` with weak/known passwords. (The baseline repo documents default `admin/admin` — remove.)
2. **RLS everywhere.** Automated test suite that, for every table and every role, attempts cross-project and cross-author reads/writes and expects zero rows / 403.
3. **Untrusted repository handling:** clone with `--depth 1 --no-recurse-submodules` by default; disable git hooks and `core.fsmonitor`; reject symlinks that escape the workspace; cap repo size, file count, file size, and scan time; run workers rootless, read-only root FS, no network, seccomp default profile. **Never execute code from the scanned repo** (no build, no tests) except inside the optional fix-verification sandbox, which has no network and no secrets.
4. **Secrets at rest:** Git tokens, LLM keys, vault creds encrypted with envelope encryption (KMS/Vault/Transit); never returned by APIs; masked in logs and error traces.
5. **LLM safety:** Section 13 controls; per-project `local_only`/`none`; prompts never contain credentials.
6. **Webhooks:** verify HMAC signatures, replay-protect with timestamp + nonce, rate-limit.
7. **Supply chain of the platform:** pinned dependencies with hashes, SBOM per release, image scanning, signed images, SLSA provenance in CI.
8. **Audit:** append-only, hash-chained `audit_log`; all model-driven decisions logged with model version.
9. **Web:** strict CSP, SameSite cookies, CSRF protection for cookie flows, output encoding, dependency audit in CI, rate limits, request size limits.
10. **Data retention:** configurable retention for code snippets, prompts, and findings; right to purge a project completely (including vectors and cached LLM outputs).

## 21. Risks and open questions (decide via ADR)

1. **Forecast labels are scarce.** Until incident data exists the forecast is a prior/EPSS blend; keep the `basis` badge and avoid selling it as prediction of specific attacks.
2. **LLM cost/latency on large repos.** Mitigate with ML pre-filter, caching, slices (not files), and PR-incremental scans.
3. **Licensing.** Verify: Semgrep community rules license terms, CodeQL commercial limits (avoid dependency), embedding/LLM model weights, dataset licenses.
4. **Language coverage vs. depth.** Start with Python, JS/TS, Java; add Go and C/C++ after Phase 5. State supported-language depth per engine in the UI.
5. **Auto-suppression risk.** Keep model-suppression off by default; enable per project after shadow metrics pass.
6. **Auto-fix risk.** Patches are proposals; never merge automatically; require verification and human review.
7. **Embedding model choice.** Benchmark 2-3 models on the seeded variant corpus in Phase 4 and record the winner in an ADR.
8. **Joern operational weight.** Run as a pooled worker with per-repo timeouts; fall back to tree-sitter-only analysis when CPG build fails (mark findings `analysis_depth=shallow`).
9. **Multi-tenancy.** v1 targets single-org self-host with project-level isolation; true multi-tenant SaaS needs extra work (quota, noisy-neighbor control).
10. **Product name and licensing model** (open-core vs. proprietary) — owner decision.
