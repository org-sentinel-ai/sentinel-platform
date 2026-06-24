# Sentinel — Runtime Supply-Chain Security for Polyglot Kubernetes

> Detect what your dependencies actually *do* at runtime. Not what a CVE database says about them.

Sentinel is a Runtime Application Self-Protection (RASP) and supply-chain platform for polyglot K8s environments. It uses eBPF to observe and block syscalls at the kernel boundary, a multi-ecosystem AST engine to reason about package capabilities, a Tier-1 distilled SLM for sub-millisecond advisory classification, and a Claude-backed forensics pipeline to translate raw kernel events into post-mortems and Safe-Pin pull requests.

## Quick Start

```bash
git clone https://github.com/org-sentinel-ai/sentinel-platform.git
cd sentinel-platform

# Bring up the full stack (Postgres, ClickHouse, control plane, dashboard,
# AST engine, forensics, SLM service, SaaS control plane, victims)
docker compose -f docker-compose.dev.yml up

# Dashboard
open http://localhost:3000

# Trigger an end-to-end IMDS SSRF detection
make trigger-imds-ssrf
```

For a real Kubernetes cluster:

```bash
./scripts/install.sh                  # Idempotent Helm install (auto-detects kind/minikube/external)
./scripts/dev-bootstrap.sh            # Create a kind cluster + load images + install chart
./scripts/seed-demo.sh                # Install victim apps + trigger one alert
```

For air-gapped / sovereign deployments:

```bash
helm install sentinel ./charts/sentinel -f charts/sentinel/values-airgapped.yaml
```

## Architecture

| Component | Language | Purpose |
|---|---|---|
| [`agent/`](agent/) | Rust (`aya-rs`) | eBPF probes (kprobe + LSM + uprobe + XDP), 5-language attribution (Python/Node/Go/JVM+Kotlin/Native), Tier-1 SLM client, COSign verification |
| [`control-plane/`](control-plane/) | Go | gRPC/REST API, novelty + drift detection, OTLP ingest, K8s CRDs, graph queries, What-If Simulator, ClickHouse analytics, mTLS |
| [`dashboard/`](dashboard/) | Next.js 15 + PixiJS | WebGL blast-radius graph, alert UI, policy/suppression management, What-If Simulator, incident reports, SSO, billing |
| [`ast-engine/`](ast-engine/) | Go | Lockfile parsing (PyPI + NPM + Go + Java + Rust), Sentinel-IR property graph, polyglot capability classification (Go via `go/parser` AST), typosquat/OSV/divergence scanners, `sentinel scan` CLI |
| [`safe-pin-bot/`](safe-pin-bot/) | Node.js (Probot) | GitHub App that opens Safe-Pin PRs replacing compromised packages |
| [`forensics/`](forensics/) | Python (FastAPI) | Anonymizer + Claude Sonnet 4.6 post-mortems + Gemini cross-check + Slack Block Kit cards |
| [`slm-service/`](slm-service/) | Python (FastAPI + ONNX) | Tier-1 distilled SLM inference (Phi-3.5-mini / DistilBERT), rule-based stub fallback |
| [`saas-control-plane/`](saas-control-plane/) | Go | Multi-tenant SaaS scaffold, anonymizer proxy, Stripe billing |
| [`corpus/`](corpus/) | Python + Node | Safe-to-distribute reproductions of real attacks (IMDS SSRF, xz, event-stream, etc.) |
| [`charts/sentinel/`](charts/sentinel/) | Helm | K8s deployment manifests with DaemonSet + RBAC + CRDs |
| [`docs/`](docs/) | Docusaurus v3 | Public documentation site |

## How It Works

```mermaid
flowchart TB
  subgraph K8s["Customer Kubernetes Cluster"]
    direction TB
    subgraph Pods["Polyglot Workload Pods"]
      P1["Python ML"]
      P2["Node Gateway"]
      P3["Go API"]
      P4["JVM Service"]
      P5["Rust / Native"]
    end

    Agent["Rust Agent (DaemonSet)<br/>kprobe / LSM / uprobe / XDP<br/>Py + Node + Go + JVM + Native attribution<br/>Tier-1 SLM client + COSign verify"]

    Control["Go Control Plane<br/>novelty + drift + OTLP + CRDs<br/>What-If Simulator + ClickHouse<br/>mTLS cert manager"]

    AST["AST Engine (Go)<br/>lockfile parse + SIR property graph<br/>capability classifier"]
    Forensics["Forensics (Python + Claude + Gemini)<br/>anonymizer + post-mortem<br/>+ Slack card + Safe-Pin patch"]
    SLM["SLM Service (ONNX)<br/>distilled model / rule-based stub<br/>sub-millisecond advisory verdict"]

    P1 -- eBPF events --> Agent
    P2 -- eBPF events --> Agent
    P3 -- eBPF events --> Agent
    P4 -- eBPF events --> Agent
    P5 -- eBPF events --> Agent
    Agent -- gRPC+mTLS --> Control
    Agent --> SLM
    Control --> AST
    Control --> Forensics
  end

  SaaS["SaaS Control Plane (Go)<br/>multi-tenant + anonymizer proxy<br/>Stripe billing"]
  Bot["Safe-Pin Bot (Probot)<br/>opens GitHub PR"]
  Dashboard["Next.js Dashboard<br/>alerts + WebGL blast radius<br/>simulator + reports + SSO + billing"]

  Control -- anonymized telemetry --> SaaS
  Forensics --> Bot
  Control --> Dashboard
```

Detailed design lives in [Sentinel-PRD.md](Sentinel-PRD.md).

## Development

### Requirements

- Docker + Docker Compose
- Go 1.23+
- Rust 1.80+ (`cargo`, plus `aya` toolchain for eBPF builds)
- Node.js 22+ and `pnpm`
- Python 3.11+ (for forensics + slm-service)
- `protoc` 25+ with `protoc-gen-go` and `protoc-gen-go-grpc`
- `cosign` (optional, for model signature verification)

### Daily Commands

```bash
make dev              # Start the whole stack via docker-compose
make dev-down         # Tear everything down
make proto            # Regenerate protobuf stubs
make build            # Build all services
make test             # Run all test suites
make lint             # Run all linters
make trigger-<name>   # Trigger an attack corpus reproduction (see corpus/)
```

### Configuration

Required environment variables for full functionality:

| Variable | Component | Purpose |
|---|---|---|
| `ANTHROPIC_API_KEY` | forensics | Claude API for post-mortems. Falls back to deterministic template when absent. |
| `GEMINI_API_KEY` | forensics | Gemini Pro cross-check for critical severity. Optional. |
| `GH_APP_ID` + `GH_APP_PRIVATE_KEY` | safe-pin-bot | GitHub App credentials. Registration walkthrough in [safe-pin-bot/README.md](safe-pin-bot/README.md). |
| `SENTINEL_SLACK_WEBHOOK_URL` | control-plane | Slack webhook for rich Block Kit alert cards. |
| `MAX_SPEND_USD_PER_DAY` | forensics | Tier-2 spend cap. Default $50. |
| `AST_ENGINE_URL` | control-plane | Default `http://ast-engine:8081` (set in docker-compose). |
| `FORENSICS_URL` | control-plane | Default `http://forensics:8082` (set in docker-compose). |
| `SLM_URL` | agent | Default `http://slm-service:8084` (set in docker-compose). |
| `CLICKHOUSE_ADDR` | control-plane | Optional. Example `localhost:9000`. Enables event-time analytics. |
| `STRIPE_SECRET_KEY` | saas-control-plane | Optional. Enables live Stripe billing. |
| `GOOGLE_CLIENT_ID` / `GITHUB_CLIENT_ID` | dashboard | Optional. Enables OAuth SSO. Dev fallback available. |
| `COSIGN_PUB_KEY` | agent | Optional. Verifies SLM model signatures. |

## Implementation Status

All 8 weeks of [IMPLEMENTATION_PLAN.md](IMPLEMENTATION_PLAN.md) are implemented, plus the full PRD roadmap (Phases 0–6 + deferred items). See [IMPLEMENTATION_STATUS.md](IMPLEMENTATION_STATUS.md) for the complete per-agent coverage matrix and endpoint listing.

### Original Sprint (Weeks 1–8)

| Week | Deliverable | Status |
|---|---|---|
| 1 | Foundation: monorepo, proto lock, docker-compose, gRPC server, dashboard scaffold | ✅ Done |
| 2 | Python `tcp_connect` detection, CPython uprobe, novelty alerts, Slack | ✅ Done |
| 3 | Node.js V8 attribution, BPF LSM block + SIGKILL fallback, policy hot-reload, kernel matrix CI | ✅ Done |
| 4 | AST engine (PyPI + NPM), capability classifier, Safe-Pin GitHub bot, drift detector | ✅ Done |
| 5 | Claude Sonnet 4.6 forensics, anonymizer, audit log, rich Slack Block Kit cards | ✅ Done |
| 6 | OTLP ingest, recursive-CTE blast radius, PixiJS WebGL graph (1k node @ 60fps) | ✅ Done |
| 7 | Suppression rules, 6 attack corpus reproductions, backpressure | ✅ Done |
| 8 | Docusaurus site, install scripts, GitHub Pages deploy | ✅ Done |

### Full PRD Additions (16 Agents)

| Deliverable | Status |
|---|---|
| Go runtime attribution (`runtime.casgstatus` uprobes) | ✅ |
| JVM runtime attribution (JVMTI agent + uprobes) | ✅ |
| Rust/native binary attribution (frame-pointer + ELF symbol fallback) | ✅ |
| XDP NIC ingress scaffold (IP blocklist, optional) | ✅ |
| K8s CRDs (`SentinelPolicy`, `BlastRadiusBudget`, `SafePinPolicy`) + controller | ✅ |
| ClickHouse integration (event-time analytics) | ✅ |
| mTLS / cert-manager (agent ↔ control-plane) | ✅ |
| SaaS control plane scaffold (multi-tenant, anonymizer proxy) | ✅ |
| What-If Simulator backend + UI | ✅ |
| WebGPU ForceAtlas2 layout worker (d3-force fallback) | ✅ |
| PDF incident report generator | ✅ |
| SSO / OAuth (Google + GitHub + dev fallback) | ✅ |
| Tier-1 SLM inference scaffold (ONNX + rule-based stub) | ✅ |
| Gemini cross-check (critical severity) | ✅ |
| Sentinel-IR full property graph | ✅ |
| Stripe billing integration | ✅ |
| COSign-signed model updates + air-gapped deployment | ✅ |

### Q3–Q4 Wedge & Land-Vector Additions

| Deliverable | Status |
|---|---|
| `sentinel scan` CLI + CycloneDX SBOM + PR-comment + `--fail-on` gate | ✅ |
| `sentinel-scan` GitHub Action (PR comment + merge gate) | ✅ |
| OSV/GHSA sweep, capability-drift, structural-hash divergence (xz shape), typosquat, freshness/maintainer, Sigstore attestation | ✅ |
| **Polyglot capability classification** for Go (`go/parser` AST) + Java/Rust (signal rules) — wired for all five ecosystems, populates SIR `granted-capability` | ✅ (SEN-14) |
| **Kotlin uprobe parity** — synthetic-frame + `invokeSuspend` resolution in `jvm.rs` | ✅ logic, CI-gated (SEN-46) |
| **Package→syscall attribution benchmark** (`agent/tests/attribution/`, ≥95% gate) | ✅ harness (SEN-45) |
| Drift fix: `/v1/capabilities` accepts `name=` **or** `package=` | ✅ |
| CI green across `proto-check / control-plane / agent / dashboard / docs`; eBPF + full-stack jobs are nightly/on-demand | ✅ |

### Validation Still Pending

The following require operator confirmation on real infrastructure:

- **eBPF on real Linux kernels.** See [agent/TESTING.md](agent/TESTING.md). The kernel matrix CI (`.github/workflows/kernel-matrix.yml`) covers 5.10 / 5.15 / 6.1 / 6.6.
- **Live Anthropic / Gemini APIs.** Set keys and exercise forensics. Without them, services return deterministic templates.
- **GitHub App.** Register the app per [safe-pin-bot/README.md](safe-pin-bot/README.md), set credentials.
- **Stripe.** Set `STRIPE_SECRET_KEY` for live billing. Without it, the UI shows plan cards but subscriptions are stubbed.
- **First `docker compose up`.** Run it locally. Integration tests in `control-plane/integration_test.go` (gated by `-tags=integration`) exercise OTLP → graph against real Postgres.

## API Reference

### Control Plane (in-cluster)

| Method | Path | Purpose |
|---|---|---|
| `GET/POST` | `/api/v1/policies` | Policy CRUD |
| `GET/DELETE` | `/api/v1/policies/{name}` | Policy detail |
| `GET/POST` | `/api/v1/suppressions` | Suppression rules |
| `DELETE` | `/api/v1/suppressions/{id}` | Suppression delete |
| `GET` | `/api/v1/audit` | Audit log |
| `GET` | `/api/v1/graph/services` | Service topology |
| `GET` | `/api/v1/graph/blast-radius` | BFS reachability |
| `POST` | `/api/v1/simulate` | What-If Simulator |
| `GET` | `/api/v1/analytics/time-series` | ClickHouse time-series |
| `GET` | `/api/v1/analytics/top-packages` | ClickHouse top packages |
| `POST` | `/v1/traces` | OTLP/HTTP trace ingest |

### AST Engine

| Method | Path | Purpose |
|---|---|---|
| `GET` | `/v1/capabilities` | Package capability lookup (`ecosystem=` + `name=` *or* `package=` + `version=`; all five ecosystems) |
| `GET` | `/v1/safe-version` | Typosquat-aware safe version |
| `POST` | `/v1/scan/typosquat` | Lockfile typosquat scan |
| `POST` | `/v1/scan/anomaly` | Freshness / maintainer-churn scan |
| `POST` | `/v1/scan/sigstore` | Sigstore attestation verification |
| `POST` | `/v1/scan/divergence` | Registry-tarball vs git-tag structural divergence |
| `POST` | `/v1/sir/build` | Build Sentinel-IR property graph |

Or run the same engine offline as a CLI: `sentinel scan --path . --sbom sbom.json --fail-on HIGH`.

### Forensics

| Method | Path | Purpose |
|---|---|---|
| `POST` | `/v1/incidents` | Post-mortem + Safe-Pin patch + Slack card |
| `POST` | `/v1/anonymize` | Anonymizer envelope test |

Curl examples in [control-plane/EXAMPLES.md](control-plane/EXAMPLES.md).

## Documentation

- [Sentinel-PRD.md](Sentinel-PRD.md) — Full architecture + GTM brief
- [PRD.md](PRD.md) — One-pager for non-technical audiences
- [IMPLEMENTATION_PLAN.md](IMPLEMENTATION_PLAN.md) — The 8-week sprint plan
- [IMPLEMENTATION_STATUS.md](IMPLEMENTATION_STATUS.md) — Complete per-agent coverage matrix
- [ROADMAP.md](ROADMAP.md) — Long-horizon 40-week roadmap
- [docs/](docs/) — Docusaurus site (auto-deployed to GitHub Pages)

## Open Source — Open Core

| Open (Apache 2.0) | Closed |
|---|---|
| eBPF probes (`agent/`) | Forensics pipeline (`forensics/`) |
| AST scanner (`ast-engine/`) | Safe-Pin auto-PR generator |
| Tier-1 rule classifier (`slm-service/`) | Dashboard (`dashboard/`) |
| CLI + GitHub Action | Multi-cluster control plane (`saas-control-plane/`) |
| Helm chart (community values) | Hosted SaaS + sovereign deploy mode |

Open-source is oxygen against Falco/Tetragon's "we already run them" objection. The closed layer is where value is extracted. Anything we open should still pass the test: *does this widen the wedge, and is it cheap for us to give away?*

## License

Apache 2.0 — see [LICENSE](LICENSE).
