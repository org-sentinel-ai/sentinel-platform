# Sentinel.ai — Product Requirements & Technical Reference Document

**Document Class:** Internal Engineering / Investor-Facing Architecture Brief
**Revision:** 0.3 (Pre-Seed, Architecture Lock)
**Author Persona:** Office of the CTO
**Date:** 2026-05-11

---

## 1. Executive Summary & Thesis

### 1.1 The Convergence Thesis

Three independent industry curves are intersecting in 2026, and the intersection is the market we intend to own:

| Curve | State in 2026 | Implication |
|---|---|---|
| **Software Supply Chain Risk** | >78% of production code is third-party; npm/PyPI typosquats and protestware incidents (`xz-utils`, `lottie-player`, `solana/web3.js`, `event-stream` v2 patterns) now arrive weekly | Static SCA (Snyk-class) is necessary but no longer sufficient — CVE-based detection is fundamentally retrospective |
| **Agentic Code Generation** | Cursor, Claude Code, Devin, and internal copilot agents now author 30–60% of merged LOC at AI-native shops | Dependency graphs mutate hourly; agents accept transitive packages no human reviewed; "vibe-coded" supply chains have no human chain-of-custody |
| **Observability Saturation** | Datadog, New Relic, and Honeycomb dominate metrics/traces but treat security as an adjacent SKU, not a first-class signal | Runtime security telemetry is fragmented from the operational graph; SOC sees alerts without service topology, SREs see topology without threat semantics |

**Thesis:** The defensive layer that wins the next decade is the one that (a) understands code **semantically across languages**, (b) enforces policy **at the syscall boundary** with sub-millisecond latency, and (c) renders the resulting blast radius **visually, in real time, on a single pane**. No incumbent simultaneously owns the AST, the kernel, and the canvas.

### 1.2 Why a Two-Tiered AI Architecture is Non-Negotiable

A single-tier AI design fails on at least one of three axes — latency, privacy, or reasoning depth. We resolve this with an asymmetric split:

- **Tier 1 — In-VPC SLMs (enforcement plane).** Sub-5ms inference budget. Operates exclusively on customer-private telemetry. Performs logic-drift classification, syscall intent scoring, and emits BLOCK/ALLOW verdicts that the eBPF dataplane consumes. Quantized 1–3B parameter models (Phi-class, Qwen-class, internally distilled) running on Apple Silicon edge boxes (M3 Pro/M4) for on-prem deployments, or `g5.xlarge`/`inf2` for AWS-resident customers.
- **Tier 2 — Frontier Cloud APIs (forensics plane).** Asynchronous, post-event. Operates only on **anonymized, structurally-hashed** telemetry. Generates post-mortems, Safe-Pin PRs, and remediation diffs using Claude (Opus/Sonnet) and Gemini Pro. Never sits in the enforcement hot path.

The privacy boundary is a hard architectural invariant, not a configuration toggle (§4.1).

### 1.3 Why Polyglot is the Defensible Wedge

A Python-only RASP loses the moment the workload calls a Go gRPC service. A JVM agent is blind to a Node.js sidecar. Single-language defenses have **language seams** that attackers pivot through. Sentinel.ai's design choice — kernel-level interception via eBPF + language-agnostic AST normalization — collapses these seams into a single graph. This is the architectural moat (§5.1).

---

## 2. Core Mechanics & Backend Architecture

### 2.1 System Topology (10,000ft)

```mermaid
flowchart TB
  subgraph VPC["Customer VPC / Kubernetes Cluster"]
    direction TB
    subgraph Pods["Polyglot Workload Pods (with Sentinel sidecars)"]
      P1["Pod: Python ML"]
      P2["Pod: Node Gateway"]
      P3["Pod: Go API"]
      P4["Pod: JVM Service"]
    end

    Agent["Node-Local Agent (Rust DaemonSet)<br/>• CO-RE eBPF loader<br/>• Ring-buffer consumer<br/>• Tier-1 SLM inference<br/>• BPF LSM verdict pusher"]

    Control["In-Cluster Control Plane (Go)<br/>• Policy CRDs<br/>• Universal AST cache<br/>• Anonymizer"]

    P1 -- eBPF events --> Agent
    P2 -- eBPF events --> Agent
    P3 -- eBPF events --> Agent
    P4 -- eBPF events --> Agent
    Agent -- mTLS / OTLP-extended --> Control
  end

  SaaS["Sentinel.ai SaaS Control Plane<br/>• Tier-2 LLM orchestration<br/>• WebGL UI<br/>• GitHub App + Slack<br/>• ClickHouse + S3 forensic store"]

  Control -- Anonymized telemetry only --> SaaS
```

### 2.2 eBPF Sandboxing & Universal System Call Interception

**Loader & Portability.** Probes are authored in C, compiled to BPF bytecode with CO-RE (Compile Once — Run Everywhere) relocations via BTF, and loaded by a Rust userspace agent (`aya-rs` for type safety; `libbpf-rs` for kernels <5.8 fallback). This sidesteps the per-kernel recompile tax that killed earlier RASP attempts.

**Attachment surface (in priority order):**

| Hook Type | Target | Purpose |
|---|---|---|
| `BPF_LSM` | `socket_connect`, `file_open`, `bprm_check_security`, `task_alloc` | **Enforcement** — return non-zero to deny. Requires kernel ≥5.7 with `CONFIG_BPF_LSM`. |
| `kprobe`/`fexit` | `tcp_connect`, `do_execveat_common`, `do_unlinkat`, `__x64_sys_ptrace` | High-fidelity observation when LSM unavailable; supports `bpf_send_signal()` as fallback enforcement. |
| `uprobe`/`uretprobe` | `node::Environment::RunCleanup`, `_PyEval_EvalFrameDefault`, `JVM_DefineClass`, `runtime.newproc` | **Polyglot semantic layer** — correlates a syscall back to a high-level call frame (function, module, package). |
| `tracepoint` | `sched:sched_process_exec`, `syscalls:sys_enter_*` | Stable ABI; used for low-cardinality breadcrumbs. |
| `XDP` (optional) | NIC ingress | DDoS / IP-block enforcement for edge nodes. |

**The Polyglot Trick — Runtime-Aware Stack Walking.** Raw syscalls are useless without language context. A `connect(2)` to `169.254.169.254` is forensically meaningless unless we can answer *which package's code initiated it*. Per-runtime resolution:

- **V8 (Node.js):** uprobes on `v8::internal::Builtin_FunctionPrototypeCall` + reading the Isolate's stack via DWARF + `v8::Local<Function>::GetScriptOrigin`. We piggyback on Node's `--perf-basic-prof` JIT-map convention.
- **CPython:** uprobe on `_PyEval_EvalFrameDefault`, walk `PyFrameObject->f_code->co_filename` chain. GIL-safe because we read in BPF, not via `ctypes`.
- **JVM:** Hybrid approach — uprobes on `JavaCalls::call` + a small JVMTI agent that publishes a perf-map for inline-cached frames. Compiled C2 frames resolved via async-profiler-style stack walking.
- **Go:** Goroutine-aware stack walking via uprobes on `runtime.casgstatus`; we read `g->stktopsp` and `g->goid` directly from BPF using BTF-driven field offsets.
- **Rust / compiled native:** Frame pointers (enforced via `-C force-frame-pointers=yes` recommendation) or DWARF `.eh_frame` walking in userspace.

**Ring buffer transport.** `BPF_MAP_TYPE_RINGBUF` (per-CPU, lock-free) to userspace at ≥1M events/sec/core. Backpressure handled by sampling at the BPF layer with a token-bucket map; we degrade gracefully rather than dropping the kernel into softlockup.

**Verifier discipline.** All probes pass the BPF verifier with bounded loops (`#pragma unroll`), no kernel-side allocation, and per-event work capped at the 1M-instruction limit. Anything heavier is offloaded to the Rust agent.

### 2.3 The Universal AST & Logic Engine

The AST engine is what lets a single security verdict reason across `package.json`, `pyproject.toml`, `go.mod`, `pom.xml`, and `Cargo.toml`. Architecture:

```mermaid
flowchart LR
  A["Source / Lockfile<br/>(per-ecosystem)"] --> B["Language Parser<br/>(tree-sitter + ecosystem extractors)"]
  B --> C["Normalized IR<br/>(Sentinel-IR / 'SIR')"]
  C --> D["Logic Index<br/>(vector + symbolic)"]
```

**Per-ecosystem parsers:**

| Ecosystem | Parser | Manifest Resolver | Notes |
|---|---|---|---|
| NPM / pnpm / Yarn | tree-sitter-typescript, tree-sitter-javascript | `pnpm.lockfile`, `npm-shrinkwrap.json` deterministic walker | Handles workspaces, hoisting collisions |
| PyPI | tree-sitter-python + libcst for semantic fidelity | `uv.lock` (preferred), `poetry.lock`, `pip-tools` | Markers and extras resolved fully |
| Go Modules | tree-sitter-go + `go/packages` driver | `go.sum` + MVS replay | Vendor mode supported |
| Maven / Gradle | tree-sitter-java + Eclipse JDT for type resolution | `dependency:tree` + Gradle tooling API | Multi-module projects |
| Cargo | tree-sitter-rust + `cargo metadata --format-version=1` | `Cargo.lock` | Feature-flag-aware resolution |

**Sentinel-IR (SIR).** A language-agnostic intermediate representation modeled as a property graph:

- **Nodes:** `Symbol`, `CallSite`, `Sink`, `Source`, `PackageVersion`, `Capability`.
- **Edges:** `calls`, `imports`, `flows-to` (taint), `granted-capability`, `transitively-depends-on`.
- **Capabilities** are a fixed enum: `NETWORK_EGRESS`, `FILE_WRITE`, `PROCESS_SPAWN`, `CRYPTO_PRIMITIVE`, `ENV_READ`, `DYNAMIC_EVAL`, etc. Every package version is annotated with the capability set required by its observable AST.

**Logic indexing.** SIR subgraphs are hashed two ways:
1. **Structural hash** (Merkle over normalized AST shape) — survives variable renaming and cosmetic refactors. Used to detect "this `dist/index.js` is structurally identical to a known-malicious payload despite different package names."
2. **Embedding** (CodeBERT-derivative, 768-dim, locally hosted) — used for fuzzy "does this look like a reverse-shell prologue?" queries against a curated corpus of historical IOCs.

This is the layer that catches **logic drift**: when `chalk@5.3.1` ships a patch version where the published `dist/` diverges semantically from the GitHub source tag, the structural hash mismatch fires before a CVE ever exists.

### 2.4 Autonomous Virtual Patching

"Virtual patching" = enforcing a policy at runtime that *would have been* the patch, without waiting for an upstream release or a redeploy. Three enforcement primitives:

| Primitive | Mechanism | Latency | Reversibility |
|---|---|---|---|
| **Network drop** | BPF LSM `socket_connect` returns `-EPERM` for `(pid, dst_cidr, dst_port)` tuple | <100µs | Hot-reload via map update |
| **Syscall block** | BPF LSM hook on `bprm_check_security` / `file_open`; signal-based fallback via `bpf_send_signal(SIGKILL)` on older kernels | <200µs | Hot-reload |
| **Memory-safe call interception** | uprobe with userspace verdict; on DENY we either (a) return-to-caller with a synthesized error using `bpf_override_return` on kprobes attached to allowed kfuncs, or (b) for compiled languages, write an `INT3`/`UD2` trap at the call site via a privileged sidecar with `CAP_SYS_PTRACE` | <500µs | Trap removal on policy revoke |

**Verdict source.** Every blockable event is gated on: `(static AST capability) AND (runtime context match) AND (Tier-1 SLM score > threshold)`. We do **not** ship blocking on pure ML inference — there is always a deterministic predicate as the second gate, because a hallucinating SLM that kills `/usr/bin/postgres` is an outage we will not own.

**Policy CRDs.** Policies are Kubernetes CRDs (`SentinelPolicy`, `BlastRadiusBudget`, `SafePinPolicy`) — GitOps-native, auditable, and reviewable as code.

---

## 3. The Observability & Visual UI Layer

### 3.1 Rendering Stack

The UI is the product's center of gravity. Customer renewal correlates more with "does it show me my blast radius in 3 seconds" than with raw detection rate.

| Layer | Technology | Reason |
|---|---|---|
| Graph rendering | **PixiJS** (WebGL2) + custom shader for edge bundling | Sigma.js maxes out around 10k nodes; we target 100k+ nodes (full polyglot org graph) with LOD culling |
| Layout | **WebGPU-accelerated ForceAtlas2** with worker-thread fallback to `d3-force` | Real-time relayout under streaming updates |
| State | **TanStack Query** + **Zustand** for client cache; **Apache Arrow** over WebSocket for hot streams | Arrow IPC keeps deserialization off the main thread |
| Frontend framework | **Next.js 15 (App Router) + React Server Components** | Streaming initial graph payloads |
| Backend graph store | **Neo4j** for relationship queries; **ClickHouse** for event-time analytics | Right tool, both jobs |

### 3.2 Cross-Stack "Blast Radius" Mapping

The blast radius view is the canonical demo. Worked example, top-to-bottom:

1. **Inception node.** A compromised `pyyaml`-typosquat (e.g., `pyymal`) is installed transitively via a Python ML service's `requirements.txt`.
2. **Vertical lift.** The graph shows the Python service node lighting up red, with the offending package highlighted at depth 3 of the dep tree (rendered as a collapsible radial sub-graph on hover).
3. **Lateral cascade.** The ML service publishes to a Kafka topic consumed by a Node.js API gateway. Sentinel's eBPF probes have already correlated the cross-service call via OpenTelemetry trace ID propagation — so the gateway node also pulses red, with an animated edge showing the propagation path.
4. **Downstream services.** Anything downstream of the gateway (a Go billing service, a JVM fraud-scoring service) is rendered in amber: *reachable from compromised surface, not yet exercised*.
5. **Data sinks.** Distributed DB nodes (RDS, DynamoDB, Aurora) that the compromised pods have IAM permission to touch are highlighted with a "data exposure" badge that quantifies row/column scope based on observed query patterns from `pg_stat_statements`-equivalent eBPF probes.

```mermaid
flowchart LR
  Pkg["pyymal@1.2.3<br/>(typosquat)"]:::bad --> MLSvc["Python ML Service"]:::bad
  MLSvc -- "Kafka: features.v2" --> Gateway["Node.js API Gateway"]:::bad
  Gateway --> Billing["Go Billing Service"]:::amber
  Gateway --> Fraud["JVM Fraud Scoring"]:::amber
  Billing -- "IAM: rds:Query" --> RDS[("Aurora<br/>customers")]:::data
  Fraud -- "IAM: dynamodb:Scan" --> DDB[("DynamoDB<br/>scores")]:::data

  classDef bad fill:#7a1f1f,stroke:#ff4d4d,color:#fff
  classDef amber fill:#7a5b1f,stroke:#ffb84d,color:#fff
  classDef data fill:#1f3a7a,stroke:#4d9aff,color:#fff
```

The visual primitive is a **directed weighted graph with three semantic edge classes**: `static-dependency`, `runtime-network-call`, and `simulated-attack-path`. Users toggle classes; the layout re-stabilizes without re-rendering from scratch.

### 3.3 The "What-If" Simulator

A virtual patch is a policy diff. Before you let an autonomous system block `socket_connect()` in production, you want to see the consequence graph.

**Workflow:**

1. SRE selects a node (e.g., `pyymal v1.2.3`) and clicks **Simulate Quarantine**.
2. The simulator clones the live SIR + last 24h of runtime telemetry into a sandboxed evaluation context.
3. A reachability analysis runs server-side: which legitimate call paths flow through this dependency? Which would break?
4. The UI overlays a "predicted impact" stratum: in green, paths that survive; in red, paths that would break; in yellow, paths with degraded performance based on synthetic latency injection.
5. A latency/error-rate forecast chart shows the predicted p50/p99 deltas, generated by replaying the last hour of traces with the proposed policy applied to the trace event stream.

This is the feature that converts a SOC tool into an SRE tool. It is also the feature that makes autonomous patching politically acceptable inside a regulated org.

### 3.4 Automated Visual Incident Reports

Raw eBPF event streams are unreadable by CISOs. The reporting pipeline transforms them:

```mermaid
flowchart TB
  A["eBPF ringbuf events"] --> B["ClickHouse (event_time index)"]
  B --> C["Incident Window Extractor (Go)"]
  C --> D["Anonymizer + Structural Redactor"]
  D --> E["Tier-2 LLM (Claude / Gemini)<br/>narrative synthesis"]
  E --> F["Mermaid + WebGL canvas snapshot composer"]
  F --> G["PDF/HTML report + Slack-embeddable card"]
```

Outputs are deterministic in structure (executive summary, timeline, blast radius, remediation diff, MTTR, regulatory mapping to SOC2/ISO 27001/PCI clauses where applicable) and LLM-authored only in prose sections. The graph diagrams in the report are the *same* WebGL canvases the UI uses, exported as vector SVG via `pixi-svg-export`.

---

## 4. Hybrid AI Integration Strategy (Data Flow)

### 4.1 The Privacy Boundary — Hard Invariant

The line between Tier 1 and Tier 2 is enforced at three layers:

| Layer | Mechanism |
|---|---|
| **Network** | Tier-2 traffic egresses only via the Sentinel control plane's *anonymization proxy*. The customer-side agent has zero allowlisted egress to `api.anthropic.com` / `generativelanguage.googleapis.com` directly. |
| **Data** | A typed `AnonymizedTelemetryEnvelope` schema. Source code is never transmitted in plaintext; only structural hashes, AST shape descriptors, and IOC fingerprints. PII tokens are NER-scrubbed locally before envelope construction. |
| **Audit** | Every Tier-2 call is logged with a content hash to a customer-readable audit log (immutable, S3 Object Lock). Customers can replay what we sent. |

**What Tier 2 sees:** structural hashes, syscall n-grams, anonymized package identifiers, severity scores, timeline metadata.
**What Tier 2 never sees:** source code, environment variables, JWT/auth tokens, customer-identifying network destinations, prompts/responses traversing customer LLM applications.

### 4.2 Tier-1 SLM Stack

- **Models:** Distilled in-house from Qwen2.5-Coder-3B and Phi-3.5-mini, quantized to Q4_K_M GGUF for Apple Silicon (M3 Pro/M4 via Metal), int8 ONNX for `g5`/`inf2`.
- **Inference runtime:** `llama.cpp` (Apple), ONNX Runtime + TensorRT-LLM (NVIDIA), Neuron SDK (Inferentia2).
- **Latency budget:** p50 ≤ 2ms, p99 ≤ 8ms per verdict. Achieved by (a) speculative decoding for the classifier head, (b) KV-cache reuse across calls in the same process group, (c) batching at 4ms tick.
- **Update channel:** Models pulled via OCI artifact registry, signed with cosign, verified by the Rust agent before swap.

### 4.3 Tier-2 Frontier Stack

- **Routing:** Claude Opus 4.x for post-mortems (long-context reasoning), Claude Sonnet for high-volume Safe-Pin PR generation, Gemini Pro 2.x as a verification cross-check on critical-severity incidents to avoid single-vendor reasoning bias.
- **Prompt caching:** Per-customer system prompts (org-specific style, allowed remediation patterns, regulatory regime) are cached on Anthropic's side via the prompt caching API — material cost savings at scale.
- **Tool use:** Tier 2 emits structured outputs validated against JSON schemas before any side effect (GitHub PR creation, Slack message) is executed. We do not pass raw LLM output to side-effecting APIs.

### 4.4 End-to-End Sequence — Compromised PyPI Package → SSRF → Block → PR

**Scenario:** A Python ML service installs `pyymal` (typosquat of `pyyaml`). On import, the malicious package issues an HTTP request to `http://169.254.169.254/latest/meta-data/iam/security-credentials/` (AWS IMDS SSRF) to exfiltrate IAM credentials.

```mermaid
sequenceDiagram
  autonumber
  participant Py as Python Pod
  participant K as Linux Kernel (BPF LSM)
  participant Ag as Node Agent (Rust)
  participant SLM as Tier-1 SLM (in-VPC)
  participant Anon as Anonymizer
  participant T2 as Tier-2 LLM (Claude / Gemini)
  participant GH as GitHub App
  participant SL as Slack
  participant UI as Sentinel UI

  Py->>K: import pyymal → connect(169.254.169.254:80)
  K->>Ag: ringbuf event {pid, dst, pkg=pyymal@1.2.3, cap=NETWORK_EGRESS}
  Ag->>Ag: Static AST gate — pkg declared NETWORK_EGRESS? NO (drift)
  Ag->>SLM: classify(features: freshness, struct_hash, dst_class, syscall_trigram)
  SLM-->>Ag: score=0.97 (malicious_egress_likely)
  Ag->>K: enforce_decisions[pid, dst] = DENY
  K-->>Py: socket_connect → -EPERM (ConnectionRefusedError)
  Note over Py,K: Hot path closed ~T+6ms — credentials never exfiltrated

  Ag->>Anon: telemetry envelope (hashed)
  Anon->>T2: post-mortem + Safe-Pin request
  T2-->>Anon: post_mortem.md + safe_pin.patch + slack_card (JSON-schema validated)
  par Side effects
    Anon->>GH: open PR (pyymal → pyyaml@6.0.2, attest hashes)
    Anon->>SL: incident card to #sec-incidents
    Anon->>UI: live graph transition red → green on merge
  end
```

The critical property: the security outcome (no IMDS credential leaks) is achieved at T+6ms. Everything after T+0.150s is humans-and-process layer, but the breach window is already closed.

---

## 5. Go-To-Market & Moat Strategy

### 5.1 Why the Incumbents Cannot Replicate This Quickly

| Incumbent | Strength | Why They Can't Easily Build This |
|---|---|---|
| **Datadog / New Relic / Dynatrace (APMs)** | Massive runtime footprint, eBPF expertise | They do not own the AST. Their tracing libraries are per-language, not cross-language-semantic. Adding multi-ecosystem AST indexing requires hiring a parallel research org and ~3yr cycle. Their RUM/APM customers also do not buy security from them — different budget center. |
| **Snyk / Socket / Endor Labs (SCA)** | Deep package intelligence, AST per ecosystem | They have no kernel presence. eBPF + LSM enforcement is a *systems* discipline (BTF, CO-RE, verifier internals) orthogonal to package research. Retrofitting requires acquisition. |
| **CrowdStrike / SentinelOne (EDR)** | Kernel agents, ML detection | They are endpoint-first, not service-mesh-first. Their AST coverage is shallow; their UI is alert-list, not graph-first. They have institutional muscle memory for blocking malware binaries, not for reasoning about NPM resolution graphs. |
| **Wiz / Orca (CNAPP)** | Cloud-config inventory, agentless | Agentless is their architectural identity and their CEO's narrative. Pivoting to in-kernel enforcement is a brand U-turn. They are runtime-blind by design. |

**Composite moat:**

1. **Tri-disciplinary team requirement** — kernel/BPF + compiler/AST + data-vis/WebGL. Each is a scarce talent pool individually; the intersection is a hiring moat.
2. **Data flywheel** — every customer's anonymized capability-drift events feed the global Tier-1 training corpus. By month 18, the in-VPC SLM is meaningfully better than what a new entrant can bootstrap.
3. **Switching cost via CRDs and GitOps** — `SentinelPolicy` resources live in customer infra repos. Rip-and-replace requires a migration, not a re-procurement.

### 5.2 Beachhead Segmentation

**Tier-A targets (first 20 logos):**

- **High-velocity AI startups** (Series A–C, Python/Node-heavy stacks, $5–50M ARR). Pain: agentic code generation has outpaced their SAST/SCA pipeline; one founder-engineer pulls a CVSS-9 quietly weekly. CISO-as-cofounder dynamic. Decision cycle: 14–28 days. ACV: $40–80k.
- **Fintech infra (B2B)** — payments, ledgers, KYC. Pain: regulatory (SOC2, PCI, NYDFS 500), polyglot by acquisition (Go core + JVM legacy + Python data). Decision cycle: 60–90 days. ACV: $150–400k.

**Tier-B (post-Series A):** Healthcare AI (HIPAA), defense-tech (ITAR, requires fully air-gapped Tier-1-only deployment — our edge story enables this), crypto/Web3 infra.

**Anti-ICP:** Enterprise WAF buyers, sovereign-cloud-only deployments without K8s, monoglot Ruby/Rails shops (Sentinel works there but the polyglot moat doesn't convert).

### 5.3 Pricing Architecture (Indicative)

| Tier | Target | Pricing | Key Gates |
|---|---|---|---|
| **Sentinel Edge** | Early-stage AI startups | $1.5k/mo flat, ≤5 services | Tier-1 only, single cluster, community Slack |
| **Sentinel Platform** | Series B+ | $8/core/mo + $0.10/Tier-2 incident | Full Tier 1 + Tier 2, GitHub App, SSO |
| **Sentinel Sovereign** | Fintech, defense, healthcare | Custom, starts at $250k/yr | Air-gapped Tier-1 deployment, dedicated SLM fine-tune, FedRAMP path |

### 5.4 Distribution & Wedge

1. **Open-source the eBPF probe layer.** A permissive-licensed `sentinel-probes` repo with CO-RE BPF programs for the five priority runtimes. This is the developer-trust wedge — Cilium / Falco demonstrated the playbook.
2. **GitHub Marketplace App.** "Safe-Pin" PRs work standalone without the runtime agent. This is a free top-of-funnel that demonstrates the AST engine's value before the customer ever signs a procurement document.
3. **Design-partner program.** 6 logos, $0 for year one, contractual co-marketing and case-study rights. Selection biased toward CTOs who present at QCon/KubeCon — distribution multiplier.

### 5.5 Risks & Mitigations

| Risk | Likelihood | Mitigation |
|---|---|---|
| Kernel ABI fragility (BPF programs break on kernel upgrades) | Medium | CO-RE + BTF + an integration matrix CI suite testing 5.4 → 6.x weekly |
| False-positive blocking causes a customer P1 outage | Medium | Default-shadow-mode for 14 days post-deploy; deterministic predicate gate before SLM verdict; per-policy circuit breaker |
| Frontier LLM cost runaway | Medium | Tier-2 invoked only on confirmed incidents; aggressive prompt caching; per-customer budget caps with hard cutoff |
| Open-source probes get forked into a competitor | Low-Medium | The probes are commodity; the SLM corpus, AST engine, and UI are the value. Forking accelerates ecosystem trust |
| Anthropic/Google upstream a competing product | Low (12mo), Medium (24mo) | We are model-agnostic at Tier 2; the moat is the in-VPC SLM + AST + eBPF combination, not the frontier dependency |

---

## Appendix A — Non-Goals (Explicit)

To prevent scope creep we explicitly exclude from v1.0:

- Windows endpoint coverage (Linux-only K8s nodes).
- IaC scanning (Terraform/Pulumi) — table stakes, but not differentiating; partner via integration.
- WAF / inline HTTP filtering — we operate below L7.
- Cloud config posture (CNAPP overlap) — out of scope; partner with Wiz/Orca via shared graph schema.

## Appendix B — Open Architectural Questions (Pre-Lock)

1. **WASM sandboxing of the Tier-1 SLM** vs. native process: WASM gives a stronger isolation story for shared-tenant edge deployments at a ~15% inference cost. Pending benchmark on M3 Pro.
2. **gVisor vs. raw eBPF LSM** for the highest-sensitivity workloads: gVisor's syscall mediation overlaps our enforcement plane; decide whether to interop or compete in that lane.
3. **Neo4j vs. a custom property-graph store** at >10M nodes: viable until ~20M, then a sharded custom store likely required. Defer until customer 50.

---

*— End of document. Distribution: Office of the CTO; Founder team; Lead investors under NDA.*
