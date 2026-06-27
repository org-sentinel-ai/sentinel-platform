# Sentinel — The Code-to-Runtime Correlation Platform

> Detect what your dependencies actually *do* at runtime — attributed to the exact package, at the exact version, that did it. Not what a CVE database says about them.

Sentinel owns a primitive almost nobody else has: a **real-time, bidirectional map between static code intent and live kernel behavior.** It uses eBPF to observe (and block) syscalls at the kernel boundary, a multi-ecosystem AST engine to reason about what a package is *allowed* to do, a Tier-1 distilled SLM for sub-millisecond advisory scoring, and a Claude-backed forensics pipeline to turn raw kernel events into post-mortems and Safe-Pin pull requests.

Runtime supply-chain security is **act one** — the sharpest wedge for that primitive. The same substrate extends to runtime-prioritized vulnerability management, AI/model/MCP supply chain, runtime exploit detection, and exposure management. The destination is mapped in **[VISION.md](VISION.md)**; how we sequence and sell it is in **[STRATEGY.md](STRATEGY.md)**.

---

## The core primitive

Every other vendor knows *either* the package *or* the syscall — never both at the source. Pre-install scanners (Snyk, Socket) see the dependency but not the kernel event. Runtime/EDR tools (Falco, Tetragon, CrowdStrike) see the kernel event but attribute it to a *process*, not the **package version inside the process**.

Sentinel closes the loop:

```
   STATIC INTENT                          RUNTIME BEHAVIOR
   ──────────────                         ────────────────
   lockfile + source AST                  eBPF: kprobe / LSM / uprobe / XDP
        │                                        │
        ▼                                        ▼
   capability set                         syscall + dst + context
   (NETWORK_EGRESS, FILE_WRITE,                  │
    PROCESS_SPAWN, ENV_READ, …)                  │
        │                                        │
        └──────────────►  JOIN  ◄────────────────┘
                            │
        "event-stream@3.3.6 made an egress connection
         its AST never granted — that is capability drift"
                            │
            ┌───────────────┼────────────────┐
            ▼               ▼                ▼
     3-gate enforce    forensics +      Safe-Pin PR
   (static ∧ runtime    anonymizer       (auto-remediate
    ∧ Tier-1 score)    post-mortem        in the lockfile)
```

That join — package→syscall attribution across **5 language runtimes** (Python, Node/V8, Go, JVM+Kotlin, Native), held to a **≥95% accuracy gate that now runs live in CI** — is the asset every expansion vector in [VISION.md](VISION.md) reuses. Honest status: the gate's first real x86_64 run measured **0%** (the BPF load + capture + scoring all work; the agent's attribution emit path is being built out). The sequenced plan to reach ≥95% is in [docs/wedge-1-accuracy.md](docs/wedge-1-accuracy.md).

---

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

---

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

### Runtime data flow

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

### The platform thesis — one substrate, many acts

The code-to-runtime join is reusable. Each expansion vector below is the *same* primitive sold to a different buyer. Full sequencing, primitive-mapping, and competitive validation in **[VISION.md](VISION.md)**.

```mermaid
flowchart LR
  Core["CODE ⇄ RUNTIME<br/>correlation core<br/>(AST capability + eBPF attribution<br/>+ anonymizer + forensics + graph)"]

  Core --> A["Act 1 — Runtime Supply Chain<br/>capability drift · Safe-Pin PRs<br/><i>shipping</i>"]
  Core --> B["Runtime-Prioritized Vulns<br/>reachable ∧ actually-executed<br/><i>near-term</i>"]
  Core --> C["Runtime SBOM + Provenance<br/>what actually loaded vs declared<br/><i>near-term</i>"]
  Core --> D["Runtime Exploit Detection<br/>which dependency was exploited<br/><i>mid-term</i>"]
  Core --> E["Egress / Data-Exfil Control<br/>identity-aware XDP egress<br/><i>mid-term</i>"]
  Core --> F["AI / Model / MCP Supply Chain<br/>capability-class agentic tools<br/><i>the second act</i>"]
  Core --> G["Exposure / Attack-Path (CTEM)<br/>SIR graph + blast radius<br/><i>long-term</i>"]

  style Core fill:#1f2937,stroke:#60a5fa,color:#fff
  style A fill:#065f46,stroke:#34d399,color:#fff
  style F fill:#5b21b6,stroke:#a78bfa,color:#fff
```

---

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

---

## What's built today

The full platform — agent, control plane, dashboard, AST engine, forensics, SLM service, SaaS scaffold, and the `sentinel scan` CLI / GitHub Action — is implemented and wired end-to-end. Highlights:

- **5-language package→syscall attribution** (Python/Node/Go/JVM+Kotlin/Native) measured by a `≥95%` accuracy harness in `agent/tests/attribution/`, now running live in CI. The BPF programs load and verify on a real kernel; the attribution emit path is in active development (current measured accuracy: **0%** — see [docs/wedge-1-accuracy.md](docs/wedge-1-accuracy.md) for the baseline and plan).
- **Polyglot capability classification** across all five ecosystems (pypi/npm/gomod/maven/cargo); Go is classified structurally via the stdlib `go/parser` AST.
- **Capability drift, structural-hash divergence (xz-class), typosquat, OSV/GHSA sweep, Sigstore attestation** — all exposed via REST and the offline CLI.
- **Claude Sonnet 4.6 forensics** behind a fail-closed anonymizer, with Gemini cross-check on critical severity and a tamper-evident audit log.
- **Safe-Pin PR bot**, **WebGL blast-radius graph** (WebGPU ForceAtlas2 layout), **What-If Simulator**, **mTLS**, **K8s CRDs**, **ClickHouse analytics**, **SSO**, **Stripe billing**.

### Validation pending on real infrastructure

A few capabilities are logic-complete but require operator confirmation on hardware the sandbox can't provide:

- **eBPF on real Linux kernels.** See [agent/TESTING.md](agent/TESTING.md). The kernel matrix CI (`.github/workflows/kernel-matrix.yml`) covers 5.10 / 5.15 / 6.1 / 6.6. The BPF-LSM kill path (gate 3) is validatable only on a real kernel.
- **Package→syscall attribution accuracy.** The agent builds and its BPF programs load + verify on a real kernel (validated), but end-to-end attribution currently measures **0%** against the ≥95% gate — the emit path (stack capture, per-runtime resolvers, `package_version`, multi-syscall) is under construction. Live gate: [`.github/workflows/attribution-accuracy.yml`](.github/workflows/attribution-accuracy.yml); baseline + plan: [docs/wedge-1-accuracy.md](docs/wedge-1-accuracy.md).
- **Live Anthropic / Gemini APIs.** Without keys, forensics returns deterministic templates; the pipeline still flows.
- **GitHub App.** Register per [safe-pin-bot/README.md](safe-pin-bot/README.md).
- **Stripe.** Set `STRIPE_SECRET_KEY` for live billing; otherwise the UI shows plan cards with stubbed subscriptions.

---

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

---

## Open Source — Open Core

| Open (Apache 2.0) | Closed |
|---|---|
| eBPF probes (`agent/`) | Forensics pipeline (`forensics/`) |
| AST scanner (`ast-engine/`) | Safe-Pin auto-PR generator |
| Tier-1 rule classifier (`slm-service/`) | Dashboard (`dashboard/`) |
| CLI + GitHub Action | Multi-cluster control plane (`saas-control-plane/`) |
| Helm chart (community values) | Hosted SaaS + sovereign deploy mode |

Open-source is oxygen against Falco/Tetragon's "we already run them" objection. The closed layer is where value is extracted. Anything we open should still pass the test: *does this widen the wedge, and is it cheap for us to give away?*

---

## Documentation

- **[VISION.md](VISION.md)** — Where the platform goes: the code-to-runtime thesis, the expansion vectors, primitive mapping, and competitive validation.
- **[STRATEGY.md](STRATEGY.md)** — The operating doc: wedge, ICP, land→expand, pricing, KPIs, and the discipline list.
- [docs/](docs/) — Docusaurus site (auto-deployed to GitHub Pages).
- [control-plane/EXAMPLES.md](control-plane/EXAMPLES.md) — curl recipes for every REST endpoint.
- [agent/TESTING.md](agent/TESTING.md) — what can / cannot be tested without a real Linux kernel.

## License

Apache 2.0 — see [LICENSE](LICENSE).
</content>
</invoke>
