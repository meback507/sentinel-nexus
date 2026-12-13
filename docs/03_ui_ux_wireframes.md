# UI/UX, design tokens and wireframes

> Design direction, tokens, information architecture, wireframes W1-W8. Live mockup of W1-W3: https://claude.ai/artifact/SiC3GLSM8gSP7HhsQ8sYuD
> Part of the Sentinel Nexus blueprint. Full context: `00_FULL_BUILD_SPEC.md`.

## 16. UI/UX specification

### 16.1 Design direction
**Concept:** a *cartographer's workbench* for code risk. Calm, light-first, high legibility; the signature element is the **Variant Map** (a node graph showing one confirmed flaw and its look-alikes across the codebase). Everything else stays quiet.

Design tokens (CSS variables; provide light and dark):
| Token | Light | Dark | Role |
|---|---|---|---|
| `--paper` | `#F2F5F4` | `#0F1514` | App background (cool mineral grey, not cream) |
| `--surface` | `#FFFFFF` | `#161E1D` | Panels |
| `--ink` | `#14201F` | `#E6EEEC` | Text |
| `--ink-muted` | `#5B6B69` | `#93A3A0` | Secondary text |
| `--line` | `#D5DEDC` | `#26322F` | Borders |
| `--primary` | `#1F5C5A` | `#4DB6AC` | Actions, selection |
| `--signal-ai` | `#5B6BDF` | `#8E9BFF` | Anything ML/LLM-originated (verdicts, variants, forecasts) |
| `--sev-critical` | `#C73A22` | `#FF6B52` | Critical |
| `--sev-high` | `#D4691A` | `#F59A4B` | High |
| `--sev-medium` | `#B88A10` | `#E3B93C` | Medium |
| `--sev-low` | `#4F7F73` | `#7DB5A6` | Low |
Severity is never conveyed by color alone: pair with an icon and a text label.

Type: **Instrument Sans** (UI, headings via weight/size contrast) and **JetBrains Mono** (code only). Scale 12/14/16/20/28/40, line-height 1.5 body. Sentence-case labels. Radius: 6px controls, 10px panels, 0 for code gutters (differentiate hierarchy; no uniform pill cards).
Motion: only on state change (panel open, status change toast, variant node expand). Respect `prefers-reduced-motion`.
Accessibility: WCAG 2.2 AA, full keyboard navigation, visible focus ring (2px `--primary`), table semantics for grids, ARIA live region for scan progress.
Copy rules: say what happens ("Create rule", "Open pull request"); errors state cause and fix; empty states offer the next action.

### 16.2 Information architecture
```
Overview · Findings · Review queue · Variants · Rules · Risk forecast
Supply chain (SBOM, dependency tree) · Fixes & PRs · Compliance · Integrations · Models (admin) · Audit log · Settings
```
Global: project switcher, command palette (`Ctrl/Cmd-K`), copilot drawer, theme toggle, user menu.

### 16.3 Wireframes (ASCII, desktop 1440)

**W1 Overview**
```
┌────────────┬───────────────────────────────────────────────────────────────────────┐
│ ◈ Nexus    │ Project: payments-api ▾            [Scan now]   ⌘K   ◐   (AB)         │
│            ├───────────────────────────────────────────────────────────────────────┤
│ Overview   │ Needs action today                                                    │
│ Findings   │ ┌─────────────┬─────────────┬─────────────┬─────────────────────────┐ │
│ Review (14)│ │ Act now  3  │ Needs review│ New variants│ Forecast: 90-day         │ │
│ Variants   │ │ SLA 48h     │ 14 findings │ 9 proposed  │ 12% (6–21%) · learned    │ │
│ Rules      │ └─────────────┴─────────────┴─────────────┴─────────────────────────┘ │
│ Forecast   │ Risk over time (6 sprints)             │ Findings by quadrant          │
│ Supply chn │ [line chart: open critical/high,       │ [stacked bar: ActNow /        │
│ Fixes      │  fixed, posture %]                     │  Critical / Opportunistic /   │
│ Compliance │                                        │  Routine]                     │
│ ...        │ Model health: FP shown 14% · suppression precision 99.3% · drift OK    │
│            │ Recent activity: scan #212 done (42s) · 2 fixes verified · rule R-88  │
└────────────┴───────────────────────────────────────────────────────────────────────┘
```

**W2 Finding triage (3-pane)**
```
┌ filters / list ─────────┬ code + evidence ─────────────────────────┬ decision panel ─────────┐
│ ▣ SQL injection  HIGH   │ app/orders.py                            │ Risk 82 · Act now        │
│   orders.py:88  ✦likely │  84  def search(req):                    │ Forecast 90d 31% (18–46) │
│ ▢ XSS reflected MED     │  85    q = req.args["q"]   ← source      │   basis: learned         │
│ ▢ Hardcoded key  HIGH   │  86    sql = f"... {q}"    ← flows       │ ✦ AI verdict: true +     │
│ ...                     │  87    cur.execute(sql)    ← sink        │   "No sanitizer on path" │
│                         │ [Slice] [Full file] [Diff of fix]        │   evidence 85,86,87      │
│                         │                                          │ Why not false positive?  │
│                         │ Variants (4)  ▸ open map                 │ [Confirm] [False pos.]   │
│                         │                                          │ [Accept risk] [Fix → PR] │
└─────────────────────────┴──────────────────────────────────────────┴──────────────────────────┘
```

**W3 Variant Map (signature screen)**
```
┌ Source finding ─────────────┐   ┌ Graph (React Flow) ─────────────────────────────────────┐
│ SQL injection · orders.py   │   │            ◉ orders.py:88  (confirmed)                  │
│ Flow: query_param → fstring │   │          ╱ T1 0.91   │ T2 1.0     ╲ T3 0.78            │
│       → cursor.execute      │   │   ● invoices.py:41   ● reports.py:120    ○ legacy.js:9  │
│ Similarity weights          │   │     likely            high-confidence     candidate     │
│  T1 0.30 T2 0.40 T3 0.30    │   │ edge thickness = combined score; ring = AI-originated   │
│ Threshold ▭▭▭▭▭▭▭░ 0.80     │   └─────────────────────────────────────────────────────────┘
│ [Confirm all likely] [Make rule from this finding]                                         │
└────────────────────────────────────────────────────────────────────────────────────────────┘
```

**W4 Risk forecast**
```
┌ Forecast ribbon: p(incident) 30/90/180d with interval band · basis badge ──────────────┐
│ Top factors (SHAP bars): internet-exposed +.12 · no sanitizer +.09 · 3 variants +.06 ... │
│ What-if: [Fix top 5] → projected 90d risk 31% → 14%                                       │
└─────────────────────────────────────────────────────────────────────────────────────────┘
```

**W5 Rule studio:** left = natural-language prompt + generated YAML editor; right = test bench (good/bad snippets, match highlights, precision on clean corpus); footer = [Validate] [Submit for approval].
**W6 Review queue:** card stack ordered by information gain; keyboard shortcuts `T` true positive, `F` false positive, `S` skip, `E` explain.
**W7 Fix review:** unified diff (Monaco) + verification checklist (finding gone ✓, no new findings ✓, tests ✓/n.a.) + [Open pull request].
**W8 Models (admin):** active vs. shadow metrics table, reliability curve, drift charts, [Promote] guarded by gate results.

Mobile/tablet: single-column; triage panel becomes a bottom sheet; Variant Map falls back to a ranked list.
