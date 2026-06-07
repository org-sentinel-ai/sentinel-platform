# Sentinel — Long-Horizon Roadmap (40 Weeks)

**Status:** Historical phase view. **Superseded for prioritization by [STRATEGY.md](STRATEGY.md)** (the current operating doc — wedge, ICP, land-expand, pricing, four-quarter roadmap, KPIs, discipline list).

**Note:** This is the phased long-horizon view, written before the 8-week sprint plan. The actually-executed plan is [IMPLEMENTATION_PLAN.md](IMPLEMENTATION_PLAN.md); the achieved coverage is in [IMPLEMENTATION_STATUS.md](IMPLEMENTATION_STATUS.md). Phases 0–3 of this roadmap are functionally covered by the sprint (with intentional cuts noted there). Phases 4–6 — SaaS multi-tenancy, full Tier-2 hardening, additional language runtimes — are now reframed in STRATEGY.md as the Q3 2026 → Q2 2027 four-quarter plan.

**Source of truth:** [Sentinel-PRD.md](Sentinel-PRD.md)
**Audience:** Founding team + dispatched coding agents

---

## Sequencing Principles

1. **One language, one signal, one screen.** Phase 1 ships Python-only detection of one signal (unexpected outbound `connect()`) onto one dashboard view. No AST, no LLM, no graph, no blocking.
2. **Detect before block.** Every enforcement primitive starts in shadow-mode for ≥2 weeks before it can deny.
3. **Open-source the agent early.** Probes go in a public repo from day one — it is also the trust wedge (PRD §5.4).
4. **No SaaS control plane until a customer demands it.** Phases 1–2 run entirely in-cluster with a local Postgres + a Next.js dashboard. The split control plane in PRD §2.1 is Phase 4+.
5. **LLM features are last.** Tier-2 (Claude/Gemini) integration only after we have a customer who has seen a real detection.

---

## Phase 0 — Foundation (Week 0–1)

**Goal:** Two engineers can commit code on Day 2.

| # | Deliverable | Notes |
|---|---|---|
| 0.1 | Monorepo skeleton (`pnpm` workspaces + Go modules + Rust workspace + Cargo) | Three subtrees: `agent/` (Rust), `control-plane/` (Go), `dashboard/` (Next.js). |
| 0.2 | CI: GitHub Actions building all three subtrees on every push | Lint, unit tests, Docker image build. Cache aggressively. |
| 0.3 | `docker-compose.dev.yml` spinning up Postgres + a Python "victim" app + a Node "victim" app | Local dev parity with prod K8s. |
| 0.4 | Helm chart skeleton (`deploy/helm/sentinel/`) | Empty templates; we fill as we build. |
| 0.5 | Pick the design partner | Block on this — Phase 1 is wasted without a real environment to test in. |

**Exit criteria:** `make dev` brings up a working local cluster. CI is green on `main`.

---

## Phase 1 — First Vertical Slice (Week 2–6)

**Goal:** Detect a real malicious package on a real Python service, in a design partner's staging cluster, and show it on a dashboard within 60 seconds.

**Scope guardrails:**
- Python only. No Node, no Go, no JVM.
- Detection only. No blocking. Shadow mode hard-coded.
- One signal: outbound TCP `connect()` to a destination this process group has never used.
- No AST, no SLM, no LLM. Pure heuristics.
- No multi-tenancy. One cluster = one customer.

### 1.1 eBPF Probe (Rust, `agent/`)

| # | Deliverable | Notes |
|---|---|---|
| 1.1.1 | `aya-rs` skeleton agent that loads a kprobe on `tcp_connect` | Single binary, no LSM yet. |
| 1.1.2 | Userspace ringbuf consumer that emits `(pid, comm, dst_ip, dst_port, ts)` to stdout | Sanity check before pipelining. |
| 1.1.3 | Pod context resolver: map `pid` → K8s pod name/namespace via `/proc/<pid>/cgroup` parse | No CRI/Kubelet calls yet — read `/proc` only. |
| 1.1.4 | Python process attribution: uprobe on `_PyEval_EvalFrameDefault` to capture top-of-stack `co_filename` | Best-effort; if it fails the event still ships without package context. |
| 1.1.5 | Package attribution: walk `co_filename` upward until we hit a `site-packages/<pkg>/` segment → set `pkg` field | Crude; ignores namespace packages. Good enough. |
| 1.1.6 | Helm DaemonSet manifest with `hostPID`, `SYS_ADMIN`, `BPF` capabilities | Document the threat-model implications in README. |

### 1.2 Control Plane (Go, `control-plane/`)

| # | Deliverable | Notes |
|---|---|---|
| 1.2.1 | gRPC server accepting `Event` stream from agents | Proto in `proto/sentinel/v1/`. |
| 1.2.2 | Postgres schema: `events`, `services`, `package_destinations` (the `(service, pkg, dst_ip)` first-seen ledger) | Single SQL file in `control-plane/migrations/`. |
| 1.2.3 | "Novelty detector": event arrives → if `(service, pkg, dst_ip)` tuple unseen in last 14 days **and** dst not in private RFC1918 → emit alert | Pure SQL window query. No ML. |
| 1.2.4 | REST API: `GET /alerts`, `GET /services`, `GET /services/:id/connections` | OpenAPI spec checked in. |
| 1.2.5 | Slack webhook integration (one channel, configured by env var) | One-line message; rich card comes in Phase 3. |

### 1.3 Dashboard (Next.js, `dashboard/`)

| # | Deliverable | Notes |
|---|---|---|
| 1.3.1 | Auth: hardcoded single-user login. No SSO. | OSS users self-host; we worry about auth at Phase 4. |
| 1.3.2 | Three pages: `/services`, `/alerts`, `/alerts/:id` | Table views only — no graph. |
| 1.3.3 | Live updates via Server-Sent Events from the control plane | WebSocket is overkill for v1. |
| 1.3.4 | Alert detail view: full event timeline + a "false positive" button that writes a suppression rule | Suppressions go in Postgres, applied at query time. |

### 1.4 Validation

| # | Deliverable | Notes |
|---|---|---|
| 1.4.1 | Reproduce the IMDS SSRF scenario from PRD §4.4 in our docker-compose env | This is our golden test. Install a synthetic typosquat that calls `169.254.169.254`. Confirm an alert appears within 60s. |
| 1.4.2 | Deploy to design partner's staging cluster | Two-week soak. Daily standup with their on-call to triage false positives. |
| 1.4.3 | Measure: total events/sec, agent CPU/mem, false-positive rate | Publish a one-pager. This is the Phase 1 "done" signal. |

**Exit criteria:** Design partner says "leave it running." FP rate <5/day per service. Agent CPU <2% steady state. One real true-positive captured (synthetic if necessary).

---

## Phase 2 — Node.js + Soft Enforcement (Week 7–10)

**Goal:** Cover the second language. Introduce blocking but only via per-rule opt-in.

| # | Deliverable | Notes |
|---|---|---|
| 2.1 | V8 uprobe for Node attribution (PRD §2.2) | Use `--perf-basic-prof` JIT-map files. |
| 2.2 | Package attribution from `node_modules/<pkg>/` path walk | Mirror the Python heuristic. |
| 2.3 | BPF LSM hook on `socket_connect` returning `-EPERM` when a policy matches | Behind a feature flag. Default off. Per-policy opt-in only. |
| 2.4 | Policy schema (YAML, not a CRD yet): `block: { service, pkg, dst_cidr }` | CRDs come in Phase 4 with K8s-native controller. |
| 2.5 | Dashboard: per-alert "Block this in the future" button → writes a policy file | Audit log of who clicked what. |
| 2.6 | Kernel compatibility matrix: test on Ubuntu 22.04, 24.04, Amazon Linux 2023, Bottlerocket | If LSM unavailable, fall back to `bpf_send_signal(SIGKILL)`. |

**Exit criteria:** A design partner has opted into ≥1 blocking rule in staging without an outage for 14 days.

---

## Phase 3 — AST Engine + GitHub PR Bot (Week 11–16)

**Goal:** Close the loop. When we detect a bad package at runtime, we also know how to fix it in code.

| # | Deliverable | Notes |
|---|---|---|
| 3.1 | `ast-engine/` subtree (Go service) | Standalone, not in the hot path. |
| 3.2 | Python ecosystem: parse `uv.lock` / `poetry.lock` / `requirements.txt`. Build dep tree. | Use existing parsers — do not write our own resolver. |
| 3.3 | NPM ecosystem: parse `pnpm-lock.yaml` and `package-lock.json` | Same. |
| 3.4 | Package capability classifier (heuristic, not ML): scan package source for imports of `socket`, `subprocess`, `fs`, etc. Emit a `capability_set`. | Cheap, regex-based. PRD §2.3's full SIR comes later. |
| 3.5 | Capability-drift rule: at alert time, cross-check observed syscall against package's declared capability set | This is the "AST gate" referenced in PRD §4.4. |
| 3.6 | GitHub App (`safe-pin-bot/`, Node.js) | Install via Marketplace per PRD §5.4.2. |
| 3.7 | On alert: open PR replacing the offending package with the nearest known-safe version | Use OSV.dev + deps.dev as the safe-version oracle. |
| 3.8 | Dashboard: PR status visible on the alert detail page | Link out to GitHub. |

**Defer:** Tree-sitter parsers for Go, Java, Rust. Embedding-based logic-drift. Sentinel-IR. All Phase 6.

**Exit criteria:** Design partner has merged ≥1 Safe-Pin PR generated by the bot.

---

## Phase 4 — SaaS Control Plane + Multi-Tenancy (Week 17–22)

**Goal:** A second customer can sign up without a founder's help.

| # | Deliverable | Notes |
|---|---|---|
| 4.1 | Split: in-cluster control plane stays for telemetry ingest; SaaS control plane (Vercel + Postgres + ClickHouse) for UI + multi-tenant alerts | First introduction of the privacy boundary. |
| 4.2 | mTLS between in-cluster agent and SaaS | Cert provisioning via a one-time install token. |
| 4.3 | Anonymizer (PRD §4.1): scrub destination IPs to CIDR class, package names to structural hashes, pod names to UUIDs before they leave the VPC | Implemented as a Go library shared between agent and ingest. |
| 4.4 | SSO (Google + GitHub OAuth) on the dashboard | Auth0 or WorkOS — do not build this. |
| 4.5 | Stripe billing: per-cluster flat rate, no metering yet | $1.5k/mo flat per PRD §5.3 "Edge" tier. |
| 4.6 | Self-serve install flow: signup → cluster token → `helm install` one-liner → first detection within 5 minutes | This is the activation funnel we'll measure forever. |
| 4.7 | K8s CRDs: `SentinelPolicy` replaces the YAML files from Phase 2 | GitOps-native per PRD §2.4. |

**Exit criteria:** Two paying customers installed end-to-end without founder intervention.

---

## Phase 5 — Tier-2 Forensics (Week 23–28)

**Goal:** Each real incident produces a CISO-readable post-mortem and a richer Slack card, asynchronously.

| # | Deliverable | Notes |
|---|---|---|
| 5.1 | Anonymized telemetry envelope schema (Protobuf) per PRD §4.1 | Test fixtures showing exactly what egresses. |
| 5.2 | Audit log: every Tier-2 call hashed and written to a customer-visible S3 bucket with Object Lock | Non-negotiable for trust. |
| 5.3 | Claude API integration (Sonnet 4.6 to start, evaluate Opus for high-severity) | Use prompt caching from day one. |
| 5.4 | Post-mortem prompt + JSON-schema validation on output | Structured output only; never pipe raw model text to side effects. |
| 5.5 | Rich Slack card: severity, blast radius summary, deep links | Replaces the one-line message from Phase 1. |
| 5.6 | Per-customer Tier-2 spend cap with hard cutoff | PRD §5.5 risk mitigation. |
| 5.7 | Gemini as cross-check on critical-severity only | Optional, behind a flag. |

**Exit criteria:** First paying customer reads a post-mortem in their inbox without any human authoring it.

---

## Phase 6 — Blast Radius Graph + Remaining Languages (Week 29–40)

**Goal:** The demo that closes deals. PRD §3.2 made real.

| # | Deliverable | Notes |
|---|---|---|
| 6.1 | OpenTelemetry trace ingestion (OTLP) → service-to-service edges in Postgres | Customer must already have OTel; we don't install it. |
| 6.2 | Graph store: stay on Postgres `pg_graph` extension until ≥1M edges. Defer Neo4j. | PRD §3.1 reserves Neo4j; we don't need it for years. |
| 6.3 | Dashboard: WebGL graph view with PixiJS | Start at 1k-node target, not 100k. The PRD's 100k claim is a Phase 8+ ambition. |
| 6.4 | Blast radius mode: BFS from a flagged node, colorize by `runtime-reachable` vs `static-only` | The PRD §3.2 demo. |
| 6.5 | Go runtime support (uprobes on `runtime.casgstatus`) | Third language. |
| 6.6 | JVM support (JVMTI agent + uprobes) | Fourth language. |
| 6.7 | Rust / native binaries via frame-pointer walking | Fifth. |

**Defer to Phase 7+:** What-If Simulator (§3.3), Sentinel-IR property graph (§2.3 full version), in-VPC SLM (PRD §4.2), incident-report PDF generator (§3.4), CRDs beyond `SentinelPolicy`.

---

## Cross-Cutting Workstreams

These run in parallel from Phase 1 onward, owned by whoever has bandwidth:

| Workstream | First milestone |
|---|---|
| **Kernel compatibility CI** | A nightly matrix testing 5.10/5.15/6.1/6.6 on Ubuntu and AL2023. Block merges that regress. |
| **Threat-model docs** | A `THREAT_MODEL.md` published with the OSS probe repo before any external user installs. |
| **Sample malicious packages** | A `corpus/` of safe-to-distribute reproductions of real incidents (`event-stream`, `xz`, `lottie-player`, etc.) used as integration tests. |
| **Customer-facing docs** | Docusaurus site at `docs.sentinel.ai` from Phase 2. |

---

## Explicit Non-Goals for the First 9 Months

These are deferred regardless of customer ask. Saying no protects the roadmap.

- **In-VPC SLM (Tier 1).** Heuristics + frontier-API forensics are sufficient until we have detection-volume data to train on. Phase 7+.
- **Windows agents.** Linux K8s only.
- **gVisor / Firecracker support.** Standard K8s nodes only.
- **The What-If Simulator.** Demo-impressive, not yet customer-blocking.
- **FedRAMP, SOC2 Type II, FIPS.** Phase 8+, customer-driven.
- **Sentinel Sovereign tier.** No air-gapped deployments year one.

---

## How to Use This with a Coding Agent

Each numbered deliverable above (e.g., `1.1.3`, `2.4`) is sized to be one agent dispatch. The prompt template:

```
Task: Implement Sentinel deliverable {N.N.N} as described in ROADMAP.md.
Context: Read Sentinel-PRD.md §{relevant section} for the design intent.
Constraints:
  - Match the phase's scope guardrails. Do not implement deferred items.
  - All code goes under the path indicated (agent/, control-plane/, dashboard/, etc.).
  - Add tests. Update Helm chart if relevant.
  - Open one PR per deliverable.
```

Dispatch deliverables within a phase in parallel where they don't share files; sequence across phases.

---

*This roadmap is intentionally aggressive on the cuts. The PRD is the destination; this roadmap is the only way to get there with two engineers and no funding. The 8-week sprint plan ([IMPLEMENTATION_PLAN.md](IMPLEMENTATION_PLAN.md)) compresses Phases 0–6 with explicit cuts to hit a demo-able product in two months.*
