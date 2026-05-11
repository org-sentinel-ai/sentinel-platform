# Sentinel — Implementation Status

**Snapshot date:** 2026-05-11
**Source plan:** [IMPLEMENTATION_PLAN.md](IMPLEMENTATION_PLAN.md)
**Dispatch:** 4 parallel agents (ALPHA / BRAVO / CHARLIE / DELTA), ~95 min wall clock, Weeks 3–8 completed in one pass.

---

## Build Status

| Component | Build | Notes |
|---|---|---|
| `control-plane/` (Go) | ✓ | All new packages compile. New deps: fsnotify, OTLP, yaml.v3. |
| `ast-engine/` (Go) | ✓ | Standalone module (its own `go.mod`). Builds clean. |
| `dashboard/` (Next.js) | ✓ | 9 routes generated. No type errors. |
| `agent/` (Rust eBPF) | Deferred | Requires Linux + eBPF toolchain — must be tested on real kernel. |
| `safe-pin-bot/` (Node) | ✓ | `package.json` present; agent-reported tests pass. |
| `forensics/` (Python) | Deferred | Runs in its docker container with installed deps. |

## Integration Seam Fixed

Control-plane was missing `AST_ENGINE_URL` and `FORENSICS_URL` env vars in [docker-compose.dev.yml](docker-compose.dev.yml). Added both — they now point at the service names DELTA created (`ast-engine:8081`, `forensics:8082`).

## Migrations

Numbered cleanly 001–009, no collisions:
- Pre-existing: `001_events`, `002_alerts`, `003_policies`, `004_services`, `005_audit`, `006_suppressions`.
- BRAVO added: `007_service_edges`, `008_audit_log`, `009_alert_forensics` (each with up + down SQL).

## Coverage Matrix — What Each Agent Delivered

| Week | Track A (eBPF) | Track B (Control Plane) | Track C (Dashboard) | Track D (AST/GH) | Track E (LLM Forensics) | Track F (Infra) |
|---|---|---|---|---|---|---|
| **2** (Python attribution) | ✓ ALPHA — CPython uprobe + cgroup parser + pod context | — | — | — | — | — |
| **3** (Node + LSM + policies) | ✓ ALPHA — V8 perf-map + BPF LSM + SIGKILL fallback | ✓ BRAVO — policy hot-reload + WatchPolicies RPC | ✓ CHARLIE — Block modal + policies UI | — | — | ✓ DELTA — kernel matrix CI |
| **4** (AST + GH PR) | — | ✓ BRAVO — drift detector (24h cache) | ✓ CHARLIE — PR card + drift callout | ✓ DELTA — AST engine + Safe-Pin Bot | — | — |
| **5** (Forensics) | — | ✓ BRAVO — async forensics client + audit log | ✓ CHARLIE — Markdown post-mortem renderer | ✓ DELTA — Slack notifier rewrite | ✓ DELTA — Anonymizer + Claude + spend cap | — |
| **6** (Graph) | — | ✓ BRAVO — OTLP ingest + recursive-CTE blast radius | ✓ CHARLIE — PixiJS WebGL graph (1k node, 60fps) | — | — | — |
| **7** (Hardening) | — | ✓ BRAVO — suppression rules | ✓ CHARLIE — suppressions UI | — | — | ✓ DELTA — attack corpus (6 reproductions) |
| **8** (Polish + launch) | — | — | — | — | — | ✓ DELTA — Docusaurus docs + install scripts + GitHub Pages CI |

## Key Endpoints Added

| Method | Path | Purpose |
|---|---|---|
| `GET/POST` | `/api/v1/policies` | Policy CRUD |
| `GET/DELETE` | `/api/v1/policies/{name}` | Policy detail |
| `GET/POST` | `/api/v1/suppressions` | Suppression rules |
| `DELETE` | `/api/v1/suppressions/{id}` | Suppression delete |
| `GET` | `/api/v1/audit?since=&actor=&limit=` | Audit log |
| `GET` | `/api/v1/graph/services` | Service graph nodes + edges |
| `GET` | `/api/v1/graph/blast-radius?from=&depth=` | BFS reachability |
| `POST` | `/v1/traces` | OTLP/HTTP trace ingest |
| `GET` | `/v1/capabilities?ecosystem=&name=&version=` | AST engine: declared capabilities |
| `GET` | `/v1/safe-version?ecosystem=&name=` | AST engine: typosquat-aware safe version |
| `POST` | `/v1/safe-pin` | Safe-Pin Bot: open Safe-Pin PR |
| `GET` | `/v1/pr-status?alert_id=` | Safe-Pin Bot: PR state |
| `POST` | `/v1/incidents` | Forensics: post-mortem + Safe-Pin patch + Slack card |
| `POST` | `/v1/anonymize` | Forensics: anonymizer (envelope test surface) |

## What Still Needs You (Cannot Validate From Sandbox)

1. **eBPF on real Linux kernel.** `agent/TESTING.md` documents the deferred verification: BPF verifier acceptance, LSM `-EPERM` enforcement, CPython uprobe attachment across Python 3.10 / 3.11 / 3.12 struct layouts, V8 stack capture from `task->thread.regs.bp`. Pushing to the kernel matrix CI (`.github/workflows/kernel-matrix.yml`) will surface most of this.
2. **Anthropic API.** Set `ANTHROPIC_API_KEY` and exercise the forensics flow. Without it, the forensics service returns a deterministic template (the rest of the pipeline still flows correctly).
3. **GitHub App.** Register via the walkthrough in `safe-pin-bot/README.md`, then set `GH_APP_ID` + `GH_APP_PRIVATE_KEY`.
4. **First `docker compose up`.** Run it locally. The integration tests in `control-plane/integration_test.go` (gated by `-tags=integration`) will exercise the OTLP → graph path against a real Postgres.
5. **Slack webhook.** Optional; set `SENTINEL_SLACK_WEBHOOK_URL` to receive the rich Block Kit cards instead of the one-line fallback.

## Dependencies Added (For Audit)

**Go (control-plane):** `github.com/fsnotify/fsnotify`, `go.opentelemetry.io/proto/otlp`, `gopkg.in/yaml.v3`. Testcontainers-go used only under `-tags=integration`.

**Go (ast-engine):** `github.com/BurntSushi/toml`, `gopkg.in/yaml.v3`.

**Rust (agent):** `once_cell` (added to existing `aya`/`tokio`/`prost` stack).

**Node (safe-pin-bot):** `@octokit/auth-app`, `simple-git`; dev: `nock`.

**Python (forensics):** `anthropic==0.39.0`, `minio==7.2.7`, `pytest`, `pytest-asyncio`, `httpx`.

**TypeScript (dashboard):** `pixi.js`, `d3-force`, `react-markdown`, `remark-gfm`, `rehype-sanitize`, `@tanstack/react-query`, `shiki`.

**Docs:** full Docusaurus v3.10 stack.

## Files Created — Top Level

```
agent/src/{events,pod_context,policy_map,perf_map,runtime_detect}.rs
agent/agent-ebpf/src/lsm.rs
agent/tests/{cgroup,perf_map,policy_map}_test.rs
agent/TESTING.md

control-plane/internal/{policies,drift,otlp,graph,audit,forensics_client,suppressions}/*.go
control-plane/migrations/{007,008,009}_*.{up,down}.sql
control-plane/integration_test.go
control-plane/EXAMPLES.md

dashboard/app/{policies,suppressions,graph}/*.tsx
dashboard/app/graph/GraphCanvas.tsx
dashboard/workers/layout.worker.ts
dashboard/lib/{api.ts,query.tsx}
dashboard/components/{NavBar,Modal,Toast,CodeBlock,BlockPolicyModal,SafePinCard,DriftCallout,PostMortem}.tsx

ast-engine/cmd/server/main.go
ast-engine/internal/{parsers,capabilities,registry}/*.go
ast-engine/testdata/

safe-pin-bot/src/index.js (full rewrite)
safe-pin-bot/{Dockerfile,README.md}

forensics/app/{main,anonymizer,llm,audit}.py
forensics/{Dockerfile,README.md}

corpus/{event-stream-hidden-import,xz-staged-backdoor,lottie-cdn-crypto-steal,reverse-shell-prologue,credential-exfil-s3}/

docs/ (Docusaurus v3, 8 pages)
scripts/{install,dev-bootstrap,seed-demo}.sh
.github/workflows/{kernel-matrix,docs}.yml
```

## Sub-Agent IDs (For Continuation)

If any track needs follow-up work, continue via SendMessage with these IDs:

| Track | Agent ID |
|---|---|
| ALPHA (eBPF) | `a216515e94c21d2cb` |
| BRAVO (Control Plane) | `a831b1ae52974e113` |
| CHARLIE (Dashboard) | `af0e03e14c5a8d822` |
| DELTA (AST/GH/LLM/Corpus/Infra) | `a86c77d65b95ec99c` |

---

*Snapshot is a point-in-time view. Treat the PRD as the destination, the IMPLEMENTATION_PLAN as the route, and this document as the mile marker.*
