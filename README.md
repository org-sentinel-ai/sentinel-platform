# Sentinel — Runtime Supply-Chain Security for Polyglot Kubernetes

> Detect what your dependencies actually *do* at runtime. Not what a CVE database says about them.

Sentinel is a Runtime Application Self-Protection (RASP) and supply-chain platform for polyglot K8s environments. It uses eBPF to observe and block syscalls at the kernel boundary, a multi-ecosystem AST engine to reason about package capabilities, and a Claude-backed forensics pipeline to translate raw kernel events into post-mortems and Safe-Pin pull requests.

## Quick Start

```bash
git clone https://github.com/org-sentinel-ai/sentinel-platform.git
cd sentinel-platform

# Bring up Postgres, control plane, dashboard, AST engine, forensics, victims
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

## Architecture

| Component | Language | Purpose |
|---|---|---|
| [`agent/`](agent/) | Rust (`aya-rs`) | eBPF probes (kprobe + LSM + uprobe), CPython/V8 attribution, policy enforcement |
| [`control-plane/`](control-plane/) | Go | gRPC/REST API, novelty + drift detection, OTLP ingest, policy CRDs, graph queries |
| [`dashboard/`](dashboard/) | Next.js 15 + PixiJS | WebGL blast-radius graph, alert UI, policy/suppression management |
| [`ast-engine/`](ast-engine/) | Go | Lockfile parsing (PyPI + NPM), capability classification, typosquat-aware safe-version lookup |
| [`safe-pin-bot/`](safe-pin-bot/) | Node.js (Probot) | GitHub App that opens Safe-Pin PRs replacing compromised packages |
| [`forensics/`](forensics/) | Python (FastAPI) | Anonymizer + Claude Sonnet 4.6 post-mortems + Slack Block Kit cards |
| [`corpus/`](corpus/) | Python + Node | Safe-to-distribute reproductions of real attacks (IMDS SSRF, xz, event-stream, etc.) |
| [`charts/sentinel/`](charts/sentinel/) | Helm | K8s deployment manifests with DaemonSet + RBAC |
| [`docs/`](docs/) | Docusaurus v3 | Public documentation site |

## How It Works

```
┌──────────────────────────────────────────────────────────────────────┐
│                  Customer Kubernetes Cluster                          │
│                                                                       │
│   Python ML pod   Node Gateway   Go API   JVM Service                │
│        │              │            │           │                      │
│        └──────────────┴────────────┴───────────┘                     │
│                       │ eBPF events                                   │
│                       ▼                                               │
│   ┌─────────────────────────────────────────────────────────────┐    │
│   │  Rust agent (DaemonSet) — kprobe / LSM / uprobe             │    │
│   │   + CPython & V8 stack walkers + per-pid policy map         │    │
│   └────────────────────────┬────────────────────────────────────┘    │
│                            │ gRPC                                     │
│                            ▼                                          │
│   ┌─────────────────────────────────────────────────────────────┐    │
│   │  Go control plane — novelty + drift + OTLP + graph CTE      │    │
│   └─────┬───────────────────────────────┬───────────────────────┘    │
│         │                               │                             │
│         ▼                               ▼                             │
│   AST engine (Go)              Forensics (Python + Claude)            │
│   capability classifier        post-mortem + Slack card + Safe-Pin    │
│                                                  │                    │
│                                                  ▼                    │
│                                       Safe-Pin Bot (Probot)           │
│                                       opens GitHub PR                 │
└──────────────────────────────────────────────────────────────────────┘
                                  │
                                  ▼
                  Next.js dashboard — alerts + WebGL blast radius
```

Detailed design lives in [Sentinel-PRD.md](Sentinel-PRD.md).

## Development

### Requirements

- Docker + Docker Compose
- Go 1.23+
- Rust 1.80+ (`cargo`, plus `aya` toolchain for eBPF builds)
- Node.js 22+ and `pnpm`
- Python 3.11+ (for forensics)
- `protoc` 25+ with `protoc-gen-go` and `protoc-gen-go-grpc`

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
| `GH_APP_ID` + `GH_APP_PRIVATE_KEY` | safe-pin-bot | GitHub App credentials. Registration walkthrough in [safe-pin-bot/README.md](safe-pin-bot/README.md). |
| `SENTINEL_SLACK_WEBHOOK_URL` | control-plane | Slack webhook for rich Block Kit alert cards. |
| `MAX_SPEND_USD_PER_DAY` | forensics | Tier-2 spend cap. Default $50. |
| `AST_ENGINE_URL` | control-plane | Default `http://ast-engine:8081` (set in docker-compose). |
| `FORENSICS_URL` | control-plane | Default `http://forensics:8082` (set in docker-compose). |

## Implementation Status

All 8 weeks of [IMPLEMENTATION_PLAN.md](IMPLEMENTATION_PLAN.md) are implemented. See [IMPLEMENTATION_STATUS.md](IMPLEMENTATION_STATUS.md) for the per-week coverage matrix and the list of endpoints.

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

### Validation Still Pending

The following cannot be verified from a sandbox environment and require operator confirmation on real infrastructure:

- **eBPF on real Linux kernels.** See [agent/TESTING.md](agent/TESTING.md). The kernel matrix CI (`.github/workflows/kernel-matrix.yml`) covers 5.10 / 5.15 / 6.1 / 6.6.
- **Live Anthropic API.** Set `ANTHROPIC_API_KEY` and exercise forensics. Without it the service returns a structured template so the rest of the pipeline still flows.
- **GitHub App.** Register the app per [safe-pin-bot/README.md](safe-pin-bot/README.md), set credentials.

## API Reference

| Method | Path | Component |
|---|---|---|
| `GET POST /api/v1/policies` | Policy CRUD | control-plane |
| `GET POST /api/v1/suppressions` | Suppression rules | control-plane |
| `GET /api/v1/audit` | Audit log | control-plane |
| `GET /api/v1/graph/services` | Service topology | control-plane |
| `GET /api/v1/graph/blast-radius` | BFS reachability | control-plane |
| `POST /v1/traces` | OTLP/HTTP trace ingest | control-plane |
| `GET /v1/capabilities` | Package capability lookup | ast-engine |
| `GET /v1/safe-version` | Typosquat-aware safe version | ast-engine |
| `POST /v1/safe-pin` | Open Safe-Pin PR | safe-pin-bot |
| `POST /v1/incidents` | Generate post-mortem + Slack card | forensics |

Curl examples in [control-plane/EXAMPLES.md](control-plane/EXAMPLES.md).

## Documentation

- [Sentinel-PRD.md](Sentinel-PRD.md) — Full architecture + GTM brief
- [PRD.md](PRD.md) — One-pager for non-technical audiences
- [IMPLEMENTATION_PLAN.md](IMPLEMENTATION_PLAN.md) — The 8-week sprint plan
- [IMPLEMENTATION_STATUS.md](IMPLEMENTATION_STATUS.md) — Per-week coverage matrix
- [docs/](docs/) — Docusaurus site (auto-deployed to GitHub Pages)

## License

MIT — see [LICENSE](LICENSE).
