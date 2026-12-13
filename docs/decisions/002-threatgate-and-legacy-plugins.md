# 002 — Preserving ThreatGate and Extended Baseline Plugins

- **Status:** Accepted
- **Date:** 2026-12-11
- **Deciders:** Project Owner & Engineering

## Context
The existing `sentinal-scanner-main` codebase includes tools beyond Sentinel Nexus v1 core:
- **ThreatGate**: RFC 8032 Ed25519 cryptographic code-to-threat-model sealing (`*.threat.md`), STRIDE analysis, DFD Mermaid generation, PR delta checks, and companion pytest security regression test generation.
- **Automotive & Enterprise Rules**: MISRA C:2012, AUTOSAR C++14, ISO 26262 ASIL-D, ISO/SAE 21434, and 73 SonarQube RSPEC rules + SonarQube Generic Issue export.
- **Extended Runtime/Demo Modules**: DAST header/CORS probe, RASP signature inspector/telemetry, Attack Path correlation, SBOM drift, and AppSec Playground challenges.

## Decision
1. Preserve and migrate **ThreatGate** cleanly under `packages/detectors/nexus_detectors/threatgate/` and expose it in `apps/cli` (`nexus threat-model`, `nexus verify-pr`, `nexus threat-graph`, `nexus init-keys`) and `apps/api/routers/plugins.py`.
2. Preserve all **MISRA/ISO-26262/SonarQube RSPEC** rules in `packages/rules` and `rules/` and SonarQube exporters in `packages/reports`.
3. Isolate **experimental/simulated runtime modules** (DAST probe, RASP telemetry, Attack Path templates, Playground sandbox, API Fuzzer) under `packages/detectors/nexus_detectors/runtime_plugins/` and `/api/v1/plugins/*`, explicitly marking simulated outputs (`simulated=True` / `origin="simulation"`) per Spec Section 20 so they never pollute core static detection precision metrics.

## Consequences
- Zero loss of existing developer tools while keeping the Sentinel Nexus core pipeline deterministic, verifiable, and faithful to the spec.
