# Sentinel.ai — Self-Hosted Runtime Security Platform

> Detect what your dependencies actually *do* at runtime. Not what a CVE database says about them.

## Quick Start

```bash
# 1. Clone and enter
 git clone https://github.com/sentinel-ai/sentinel.git && cd sentinel

# 2. Start the dev stack
 make dev

# 3. Open the dashboard
 open http://localhost:3000

# 4. Inject a fake event to verify the pipe
 make inject-fake-event
```

## Architecture

| Component | Language | Purpose |
|---|---|---|
| `agent/` | Rust (aya-rs) | eBPF probes + node-local telemetry |
| `control-plane/` | Go | gRPC/REST API, policy engine, alerting |
| `dashboard/` | Next.js 15 | WebGL blast-radius graph, alert UI |
| `ast-engine/` | Go + Node.js | Lockfile parsing, capability classification |
| `forensics/` | Python (FastAPI) | Tier-2 LLM integration, anonymizer |
| `charts/sentinel/` | Helm | K8s deployment manifests |

## Development

### Requirements
- Docker & Docker Compose
- Go 1.23+
- Rust 1.80+ (with `cargo`)
- Node.js 22+ & pnpm
- `protoc` 25+ & `protoc-gen-go` / `protoc-gen-go-grpc`

### Daily Commands

```bash
make dev-up      # Start Postgres, control plane, dashboard, victim apps
make dev-down    # Tear everything down
make proto       # Regenerate protobuf stubs
make build       # Build all services
make test        # Run all test suites
make lint        # Run all linters
```

### Kubernetes (kind)

```bash
make kind-up        # Bootstrap a local kind cluster
make helm-install   # Install Sentinel chart
```

## Week-by-Week Progress

| Week | Deliverable | Status |
|---|---|---|
| 1 | Foundation, proto lock, skeletons, `make dev` | 🚧 In Progress |
| 2 | Python `tcp_connect` detection, novelty alerts | 🔮 Planned |
| 3 | Node.js support, BPF LSM blocking | 🔮 Planned |
| 4 | AST engine, Safe-Pin GitHub bot | 🔮 Planned |
| 5 | Claude forensics, rich Slack cards | 🔮 Planned |
| 6 | WebGL blast-radius graph | 🔮 Planned |
| 7 | Attack corpus, hardening | 🔮 Planned |
| 8 | Docs, OSS launch | 🔮 Planned |

## License

MIT — See [LICENSE](LICENSE)
