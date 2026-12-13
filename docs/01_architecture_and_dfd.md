# Architecture and data flow diagrams

> System architecture, scan pipeline, DFD levels 0-2, ML feedback loop, trust boundaries.
> Part of the Sentinel Nexus blueprint. Full context: `00_FULL_BUILD_SPEC.md`.

## 4. System architecture

### 4.1 Logical layers
```mermaid
flowchart TB
  subgraph Clients
    UI[Web UI - Next.js]
    IDE[VS Code extension]
    CLI[CLI / pre-commit]
    VCS[Git host webhooks - GitHub/GitLab/Azure]
  end
  subgraph Edge
    GW[API Gateway / Reverse proxy - TLS, rate limit]
  end
  subgraph Core[Core services - FastAPI]
    AUTH[Auth + Policy - OIDC, RBAC, RLS]
    API[REST + WebSocket API]
    ORCH[Scan Orchestrator]
    RULES[Rule Service - NL to rule, validation]
    TRIAGE[Triage + Feedback Service]
    RISK[Risk + Forecast Service]
    FIX[Fix Service - patch, verify, PR]
    INTEG[Integrations - tickets, chat, vault]
    REPORT[Reports + Exporters - SARIF, SBOM, VEX, PDF]
  end
  subgraph Workers[Sandboxed workers - Celery]
    ING[Ingest - clone, diff, language detect]
    PARSE[Parse - tree-sitter, Joern CPG]
    DET[Detectors - SAST, SCA, Secrets, IaC, Container, API]
    VAR[Variant Engine]
    FPR[FP Reducer - ML + LLM]
    ML[ML Training + Inference]
  end
  subgraph Data
    PG[(PostgreSQL + pgvector + RLS)]
    RD[(Redis - queue, cache)]
    S3[(MinIO / S3)]
    MLF[(MLflow registry)]
  end
  subgraph External
    LLM[LLM providers - cloud or local Ollama/vLLM]
    INTEL[Threat intel - OSV, NVD, KEV, EPSS]
    TRK[Jira / Linear / Slack / Vault]
  end
  Clients --> GW --> API
  API --> AUTH
  API --> ORCH --> RD --> Workers
  Workers --> PG
  Workers --> S3
  ML --> MLF
  FPR --> LLM
  FIX --> LLM
  RULES --> LLM
  RISK --> INTEL
  INTEG --> TRK
  VCS --> GW
  API --> PG
```

### 4.2 Core design rules
1. **API never scans.** It enqueues a `ScanJob` and returns `202` with a job id; progress streams over WebSocket/SSE.
2. **One normalized `Finding` model** for every engine (Section 8). Engines are plugins implementing `Detector`.
3. **Events, not calls, between pipeline stages** (`scan.started`, `findings.detected`, `findings.enriched`, `finding.triaged`, `fix.proposed`, …) over Redis streams. Stages are idempotent and re-runnable.
4. **Isolation in the database** (RLS) so a bug in an endpoint cannot leak cross-project data.
5. **Everything ML is versioned and shadow-first**: a new model scores in parallel and is promoted only when metrics beat the active one (Section 11.5).
6. **LLM calls go through one gateway** that redacts secrets, enforces budgets, caches, validates JSON, and logs prompts/outputs (redacted) for audit.

### 4.3 Scan pipeline (stages)
```mermaid
flowchart LR
  A[S0 Ingest\nclone shallow, diff, detect langs] --> B[S1 Parse\ntree-sitter AST, Joern CPG]
  B --> C[S2 Detect\nrules, taint, secrets, SCA, IaC, API]
  C --> D[S3 Normalize + Fingerprint\nFinding schema]
  D --> E[S4 Variant Engine\nstructural, semantic, embedding]
  E --> F[S5 FP Reducer\nML score then LLM triage on code slice]
  F --> G[S6 Risk + Forecast\nCVSS, EPSS, KEV, reachability, exposure]
  G --> H[S7 Fix\nLLM patch then verify]
  H --> I[S8 Publish\nUI, tickets, PR comments, SARIF]
```

## 5. Data flow diagrams

Notation: rectangles = external entities, circles/rounded = processes, open-ended = data stores. `TB` = trust boundary.

### 5.1 DFD Level 0 — context
```mermaid
flowchart LR
  DEV[Developer]:::ext
  SEC[Security engineer]:::ext
  AUD[Auditor]:::ext
  GIT[Git host]:::ext
  LLM[LLM provider]:::ext
  INT[Threat-intel feeds]:::ext
  TRK[Ticketing / chat]:::ext
  P((Sentinel Nexus\nAppSec platform))
  DEV -- code push, PR, IDE scans --> P
  P -- findings, fixes, PR comments --> DEV
  SEC -- policies, rules, triage decisions --> P
  P -- risk dashboards, alerts --> SEC
  AUD -- evidence requests --> P
  P -- compliance reports, attestations --> AUD
  GIT -- repo contents, webhooks --> P
  P -- PRs, status checks --> GIT
  P -- redacted code slices, prompts --> LLM
  LLM -- structured verdicts, patches --> P
  INT -- CVE, EPSS, KEV, advisories --> P
  P -- tickets, notifications --> TRK
  classDef ext fill:#eef,stroke:#446;
```

### 5.2 DFD Level 1 — main processes and stores
```mermaid
flowchart TB
  U[Users]:::ext
  G[Git host]:::ext
  L[LLM provider]:::ext
  I[Threat intel]:::ext
  T[Ticketing]:::ext

  P1((1.0 Authenticate\nand authorize))
  P2((2.0 Manage projects\nand policies))
  P3((3.0 Ingest and parse\nsource))
  P4((4.0 Detect\nvulnerabilities))
  P5((5.0 Variant\nmatching))
  P6((6.0 Reduce false\npositives))
  P7((7.0 Score risk\nand forecast))
  P8((8.0 Generate and\nverify fixes))
  P9((9.0 Report, notify,\nintegrate))
  P10((10.0 Learn from\nfeedback))

  D1[(D1 Users, roles,\nmemberships)]
  D2[(D2 Projects, policies,\nrules)]
  D3[(D3 Findings,\nfingerprints)]
  D4[(D4 Code vectors\nand patterns)]
  D5[(D5 Threat intel\ncache)]
  D6[(D6 Model registry\nand training sets)]
  D7[(D7 Audit log)]
  D8[(D8 Artifacts: SBOM,\nreports, CPG)]

  U --> P1 --> D1
  P1 --> D7
  U --> P2 --> D2
  G --> P3
  D2 --> P3
  P3 --> D8
  P3 --> P4
  D2 --> P4
  P4 --> D3
  D3 --> P5
  D4 <--> P5
  P5 --> D3
  D3 --> P6
  P6 <--> L
  D6 --> P6
  P6 --> D3
  I --> D5 --> P7
  D3 --> P7
  D6 --> P7
  P7 --> D3
  D3 --> P8
  P8 <--> L
  P8 --> G
  D3 --> P9
  P9 --> T
  P9 --> D8
  P9 --> U
  U -- triage actions --> P10
  P10 --> D6
  P10 --> D4
  P10 --> D3
  P2 --> D7
  P9 --> D7
  classDef ext fill:#eef,stroke:#446;
```

### 5.3 DFD Level 2 — detection, variant, FP reduction
```mermaid
flowchart LR
  SRC[(Cloned workspace\nread-only)] --> AST[4.1 Parse AST\ntree-sitter]
  SRC --> CPG[4.2 Build CPG\nJoern]
  AST --> RUL[4.3 Rule matching]
  CPG --> TNT[4.4 Taint / dataflow]
  SRC --> SCA[4.5 SCA + reachability]
  SRC --> SEC[4.6 Secrets + IaC + API]
  RUL --> NORM[4.7 Normalize + fingerprint]
  TNT --> NORM
  SCA --> NORM
  SEC --> NORM
  NORM --> FND[(Findings)]
  FND --> SF[5.1 Structural fingerprint]
  FND --> SS[5.2 Semantic flow signature]
  FND --> EM[5.3 Embedding + ANN search]
  SF --> VM[5.4 Variant scorer]
  SS --> VM
  EM --> VM
  VM --> FND
  FND --> FE[6.1 Feature builder]
  CPG --> SL[6.2 Code slicer]
  FE --> CL[6.3 FP classifier\nLightGBM, calibrated]
  SL --> LT[6.4 LLM triage\nstructured verdict]
  CL --> DEC[6.5 Decision policy\nsuppress, keep, ask human]
  LT --> DEC
  DEC --> FND
```

### 5.4 DFD — ML feedback loop
```mermaid
flowchart LR
  H[Reviewer action:\nTP / FP / fixed / accepted risk] --> LBL[Label store]
  INC[Incident or pentest\nlinked to finding] --> LBL
  LBL --> FS[Feature snapshot\nat decision time]
  FS --> TR[Training jobs\nFP model, forecast model, embedding fine-tune]
  TR --> REG[(Model registry)]
  REG --> SH[Shadow scoring\nparallel to active]
  SH --> GATE{Beats active on\nholdout + safety checks?}
  GATE -- yes --> PROMO[Promote]
  GATE -- no --> KEEP[Keep active]
  PROMO --> INF[Inference in pipeline]
  INF --> H
```

### 5.5 Trust boundaries and top threats (STRIDE summary)
| Boundary | Crosses | Main threats | Required controls |
|---|---|---|---|
| TB1 Internet → Gateway | user/API/webhook traffic | Spoofing, DoS, tampering | TLS 1.2+, OIDC, rate limits, webhook HMAC verification |
| TB2 API → Workers | scan jobs | Elevation, tampering | Signed job payloads, least-privilege worker identity |
| TB3 Workers → untrusted repo | cloned source | **Code execution, path traversal, zip bombs** | Never execute repo code; read-only mount; size/time limits; rootless container; no network |
| TB4 Platform → LLM provider | code slices, prompts | **Data exfiltration, prompt injection, secret leak** | Secret redaction, allow-listed providers, per-project "no external LLM" switch, output schema validation, never feed LLM output to a shell |
| TB5 Platform → Git host/ticketing | tokens, PRs | Token theft, repudiation | Encrypted tokens (envelope encryption, KMS/Vault), scoped PATs/Apps, audit log |
| TB6 User ↔ User (tenancy) | findings | Information disclosure | Postgres RLS on project and author scope; tests that try cross-project reads |
