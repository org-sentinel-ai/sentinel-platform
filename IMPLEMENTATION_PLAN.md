# Sentinel — 8-Week Implementation Plan (Agent-Dispatched)

**Source of truth:** [Sentinel-PRD.md](Sentinel-PRD.md)
**Dispatcher:** Founder → Opencode agents, parallelized.
**Hard deadline:** 8 weeks from kickoff.
**Starting state:** Empty repo.

---

## Reality Check (Read First)

Two months is achievable for a **single-tenant, self-hosted, demo-able product** that detects malicious package behavior on Python + Node, opens Safe-Pin PRs, and renders a basic blast-radius graph. It is **not** achievable for a multi-tenant SaaS with billing, SSO, SOC2, in-VPC SLMs, and five-language support — that is what the PRD describes at maturity.

**What AI agents compress (5–10×):** boilerplate, scaffolding, proto/API definitions, tests, refactors, docs, second-language ports of an already-working pattern.

**What they do not compress:**
- eBPF iteration on real kernels (verifier rejects → fix → reload — wall-clock bound).
- False-positive triage (needs real workloads running for hours/days).
- LLM API integration debugging (rate limits, prompt iteration).
- Anything that requires a human design partner on the other end.
- Your own review/decision cycles.

**The cut:** kill SaaS/multi-tenant/billing/SSO/compliance entirely from the 8-week window. Single-tenant, self-hosted, OSS. That is the only way the math works.

---

## What Ships at Week 8

A self-hosted Sentinel install that:

1. Detects unexpected outbound network behavior from Python and Node services in a Kubernetes cluster.
2. Optionally blocks it (opt-in per rule, BPF LSM).
3. Cross-references against a heuristic AST capability classifier (npm + PyPI).
4. Posts a rich Slack alert.
5. Opens a GitHub PR with a Safe-Pin replacement.
6. Generates a Claude-authored post-mortem.
7. Renders a basic WebGL blast-radius graph (1k-node target).

Single tenant. Single cluster. No billing, no SSO, no SaaS control plane. You install it via `helm install` on your own infra.

---

## Parallel Workstream Model

Six tracks run concurrently from Day 1. Each is one Opencode agent dispatch lane. The founder reviews and merges; tracks rarely block each other because the shared interface (Protobuf + REST schema) is locked at end of Week 1.

| Track | Owner Lane | Language |
|---|---|---|
| **A — eBPF Agent** | Agent-A | Rust (`aya-rs`) |
| **B — Control Plane** | Agent-B | Go |
| **C — Dashboard** | Agent-C | Next.js / TypeScript / PixiJS |
| **D — AST Engine + GitHub Bot** | Agent-D | Go + Node.js |
| **E — LLM Forensics** | Agent-E | Python (FastAPI) |
| **F — Infra / Helm / CI** | Agent-F | YAML / Bash |

---

## Week-by-Week Schedule

### Week 1 — Foundation + Interface Lock

**The single most important week.** If the schemas are wrong, everything downstream is rework.

| Track | Deliverable |
|---|---|
| F | Monorepo (`pnpm` + Go + Cargo workspaces), CI on every push, `docker-compose.dev.yml` with Postgres + Python victim + Node victim. |
| F | Helm chart skeleton. Kind cluster bootstrap script. |
| **All** | **Lock `proto/sentinel/v1/*.proto`** — `Event`, `Alert`, `Service`, `Policy`, `TelemetryEnvelope`. Single PR, all tracks review. |
| **All** | **Lock REST OpenAPI spec** for dashboard ↔ control-plane. |
| A | Rust agent skeleton: loads a dummy kprobe on `tcp_connect`, emits to stdout. No K8s yet. |
| B | Go gRPC server stub accepting `Event` stream → Postgres. Schema migration in `migrations/`. |
| C | Next.js skeleton, hardcoded login, empty `/services` `/alerts` pages. |

**End-of-week gate:** `make dev` brings everything up. A fake event flows agent → control-plane → dashboard.

### Week 2 — First Real Detection (Python)

| Track | Deliverable |
|---|---|
| A | Real `tcp_connect` kprobe + ringbuf to userspace. Pod context via `/proc/<pid>/cgroup`. |
| A | CPython uprobe on `_PyEval_EvalFrameDefault` → resolve `co_filename` → walk to `site-packages/<pkg>/`. |
| B | Novelty detector SQL: `(service, pkg, dst_ip)` first-seen-in-14d → alert. Suppression rules table. |
| B | Slack webhook (one-line message). |
| C | `/alerts` table view with live SSE updates. `/alerts/:id` detail page. |
| F | DaemonSet manifest with `hostPID` + BPF caps. Document threat model. |

**End-of-week gate:** Reproduce the IMDS SSRF scenario from PRD §4.4 in `docker-compose`. Alert appears in the dashboard within 60s.

### Week 3 — Node.js Support + Blocking

| Track | Deliverable |
|---|---|
| A | V8 uprobe + `--perf-basic-prof` JIT-map reader. Package attribution from `node_modules/<pkg>/`. |
| A | BPF LSM hook on `socket_connect` returning `-EPERM`. Per-rule opt-in, default off. Kernel compat fallback (`bpf_send_signal(SIGKILL)`). |
| B | Policy YAML schema + hot-reload watcher. Audit log of policy changes. |
| C | "Block this in the future" button on alert detail → writes policy. |
| F | Kernel matrix CI: Ubuntu 22.04 / 24.04 / AL2023 / Bottlerocket via Kind + Lima. |

**End-of-week gate:** A blocking rule prevents the IMDS SSRF call. Node.js victim app triggers the same detection path.

### Week 4 — AST Engine + GitHub PR Bot

| Track | Deliverable |
|---|---|
| D | `ast-engine/` Go service. Parse `uv.lock` / `poetry.lock` / `requirements.txt` and `pnpm-lock.yaml` / `package-lock.json`. |
| D | Heuristic capability classifier: regex-scan package source for `socket`, `subprocess`, `fs`, `child_process`, `eval`, etc. Emit `capability_set` per `(pkg, version)`. Cache in Postgres. |
| D | Capability-drift rule: at alert time, cross-check observed syscall against package's declared `capability_set`. Promote alert severity on drift. |
| D | GitHub App scaffold (`safe-pin-bot/`). On alert, open PR replacing offending package with nearest safe version from OSV.dev + deps.dev. |
| C | Show PR status + capability drift on alert detail page. |

**End-of-week gate:** A synthetic typosquat triggers (a) a runtime alert, (b) a capability-drift severity bump, (c) an open Safe-Pin PR.

### Week 5 — LLM Forensics (Tier-2)

| Track | Deliverable |
|---|---|
| E | FastAPI service `forensics/`. Anonymizer: scrub IPs → CIDR class, package names → structural hashes, pod names → UUIDs. Test fixtures showing exactly what egresses. |
| E | Claude integration (Sonnet 4.6) with prompt caching from day one. Structured-output JSON schema for `PostMortem`, `SafePinPatch`, `SlackCard`. Validation gate before any side effect. |
| E | Per-customer spend cap with hard cutoff. Audit log to local S3-compatible (MinIO) with Object Lock semantics. |
| B | Replace Phase 2's one-line Slack message with rich card from Tier-2. |
| C | Post-mortem rendering on alert detail page. |

**End-of-week gate:** First end-to-end automated incident — detection → block → AST cross-check → Slack card → Safe-Pin PR → post-mortem — with no human in the loop.

### Week 6 — Blast Radius Graph

| Track | Deliverable |
|---|---|
| B | OTLP ingest endpoint. Service-to-service edges from traces into Postgres. |
| B | Graph queries via Postgres recursive CTEs. (Neo4j deferred to post-launch.) |
| C | PixiJS WebGL graph view. 1k-node target. Force-directed layout via worker thread. |
| C | Blast-radius mode: BFS from flagged node, colorize `runtime-reachable` vs `static-only` vs `data-sink`. Match PRD §3.2 demo. |
| C | Three edge classes (static-dep, runtime-call, simulated-attack) with toggle. |

**End-of-week gate:** The PRD §3.2 demo runs live against the docker-compose env.

### Week 7 — Hardening + Sample Attack Corpus

| Track | Deliverable |
|---|---|
| F | `corpus/` of safe-to-distribute reproductions: `event-stream`-style, `xz`-style, `lottie-player`-style, IMDS SSRF, reverse-shell prologue, file exfil to S3. Each is an integration test. |
| A | Backpressure: BPF-side token-bucket sampling. Verify ≥1M events/sec/core on a Hetzner AX102. |
| A | Verifier discipline pass: bounded loops, no kernel allocation, per-event work cap. |
| B | Suppression rules UX: per-service, per-package, per-destination. False-positive feedback loop. |
| **All** | Bug bash: every track runs the corpus, files everything that breaks. |

**End-of-week gate:** Clean run through the entire attack corpus. No P1 bugs open.

### Week 8 — Polish + Public Launch

| Track | Deliverable |
|---|---|
| F | Docusaurus docs site (`docs/`). Install guide. Threat model. Architecture overview. |
| F | One-command install: `curl ... \| sh` → Helm install → first detection in ≤5 minutes on a fresh kind cluster. |
| **All** | OSS the eBPF probes repo (`sentinel-probes/`) per PRD §5.4.1. |
| F | Launch artifacts: HN post, X thread, demo video, design-partner outreach list (10 names). |
| **All** | Founder runs the install on their own infra, soaks for 72 hours. |

**End-of-week gate:** Public OSS release. First external `helm install` from someone who is not the founder.

---

## Parallel Dispatch Matrix

This is how to actually run the plan. Each cell is a concurrent Opencode dispatch.

| Week | Track A (Agent) | Track B (CP) | Track C (UI) | Track D (AST/GH) | Track E (LLM) | Track F (Infra) |
|---|---|---|---|---|---|---|
| 1 | Skeleton | gRPC stub | Skeleton | — | — | Mono, CI, Helm, **proto lock** |
| 2 | Py uprobe + tcp_connect | Novelty + Slack | Alert views | — | — | DaemonSet manifest |
| 3 | Node uprobe + LSM block | Policy schema | Block button | — | — | Kernel matrix CI |
| 4 | Stability fixes | Severity rules | PR status UI | **AST + GH bot** | — | — |
| 5 | Stability fixes | Rich Slack | Post-mortem UI | Safe-Pin refinement | **Anonymizer + Claude** | — |
| 6 | Stability fixes | OTLP + edges | **WebGL graph** | — | — | — |
| 7 | Backpressure | Suppression UX | Graph polish | Corpus tests | Audit log | Attack corpus |
| 8 | Final pass | Final pass | Final pass | Final pass | Final pass | **Docs, launch, install** |

Three things run in parallel every week. The constraint is founder review bandwidth, not agent throughput.

---

## Hard Cuts (Defer Past Week 8)

These appear in the PRD; **do not build any of them in the 8-week window**:

- Multi-tenant SaaS control plane.
- Stripe billing, SSO, WorkOS, Auth0.
- In-VPC SLMs (Tier-1 ML). Use heuristics + Tier-2 Claude only.
- Go / JVM / Rust runtime attribution. Python + Node only.
- Sentinel-IR property graph. Heuristic capability sets only.
- What-If Simulator.
- Incident-report PDF generator.
- Neo4j. Postgres-only.
- SOC2, FedRAMP, FIPS, HIPAA.
- Windows agents. Linux only.
- gVisor / Firecracker support.
- CRDs. Plain YAML policies.
- 100k-node graph rendering. 1k-node target.
- WebGPU layout. Worker-thread `d3-force` only.
- Anonymizer-proxy SaaS egress. The Tier-2 service runs in the customer's own cluster and calls Claude directly using a customer-provided API key.

If a customer asks for any of these, the answer is "post-launch, paid tier." Saying yes to any of them inside the 8 weeks kills the deadline.

---

## Real-World Constraints That Can Push the Date

Be honest about these — they are not under agent control:

| Risk | Likely impact | Mitigation |
|---|---|---|
| BPF LSM unavailable on a kernel the founder tests on | +3 days | Kprobe-fallback path is mandatory by Week 3. |
| Claude API rate-limit or output-schema drift | +2 days | Build a recorded-fixtures test suite in Week 5; don't depend on live API for CI. |
| PixiJS / WebGL renders slow on the founder's laptop | +2 days | Cap node count at 1k; add LOD culling only if needed. |
| GitHub App approval / Marketplace flow | +5 days (wall clock) | Start the GitHub App registration on Day 1. It is asynchronous. |
| First real-world install reveals a verifier rejection on a kernel we didn't test | +3 days | Add the Hetzner / EC2 nightly soak in Week 1, not Week 7. |

Sum of likely slip: ~2 weeks. **Plan for 8, hold the line at 10.**

---

## Daily Cadence

- **Morning standup with self (15 min):** What did each agent merge overnight? What's the blocker?
- **3× daily dispatch:** 9am, 1pm, 6pm. Each dispatch sends 2–4 agents on independent deliverables.
- **End-of-day integration:** Pull main, run `make dev`, run the corpus. If red, the next morning's dispatch is "fix this," not new features.
- **Weekly demo to yourself:** Record a 5-minute Loom every Friday. If you can't demo it, it doesn't exist.

---

## Opencode Dispatch Template

```
Task: Implement Sentinel deliverable {Week N, Track X}: {one-line description}.
Source of truth:
  - Sentinel-PRD.md §{section} for design intent.
  - IMPLEMENTATION_PLAN.md Week {N} for scope guardrails.
  - proto/sentinel/v1/ for the schema contract.
Constraints:
  - Stay inside the week's track. Do not touch other tracks' files.
  - Match the cut list — do not implement deferred items even if "easy."
  - Add tests. Update Helm chart + docs if the deliverable changes either.
  - One PR. Title format: "[W{N}/{Track}] {description}".
Acceptance:
  {explicit end-of-week gate criterion this deliverable contributes to}
```

---

*This plan trades scope for speed. Two months ships a credible OSS product and the launch surface to convert design partners. The PRD's full vision is a 12-month roadmap that begins on Week 9, not Week 1.*
