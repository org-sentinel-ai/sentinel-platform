# Sentinel — Operating Strategy

**Status:** Living document. Source of truth for backlog prioritization, hiring, and discipline.
**Last revised:** 2026-06-25.
**Companion docs:** [VISION.md](VISION.md) (where the platform goes — the multi-act expansion), [CLAUDE.md](CLAUDE.md) (architectural invariants).

If a Linear ticket, hire, deal, or blog post does not defend one of the wedges in §2 — or pave the road to one of the expansion acts in [VISION.md](VISION.md) — it is a distraction.

> **Scope note.** This doc governs **act one** (runtime supply chain) — the sharpest wedge and the thing we sell *today*. We are not a supply-chain company; we are a **code-to-runtime correlation** company, and supply chain is the first market for that primitive. The multi-act expansion (runtime-prioritized vulns → AI/model/MCP supply chain → runtime exploit detection → exposure management) lives in [VISION.md](VISION.md). The discipline list in §8 still holds: those are things we will not build *as detours*. They are different from the deliberate, sequenced expansion in VISION — which reuses the same wedge rather than diluting it.

---

## 1. The strategic question

We cannot out-spend Snyk on CVE marketing, out-distribute Falco, out-platform Aqua, or out-hire Tetragon's kernel team. The strategic question is **not** "how do we beat them on their axes." It is:

> *What axis can we own so completely that they have to come fight us on our ground?*

The answer this document defends: **"Which package, at which version, made this syscall — and was it allowed to?"**

No other vendor links the npm/pypi/maven package to the kernel event it caused. Everyone either knows the package OR the syscall, never both at the source. Every decision below either widens that gap or is rejected.

---

## 2. The wedge — three defensible claims

1. **Package-to-syscall linkage.** Polyglot uprobes (Python, Node, Go, JVM, Native) ship today. ~18-month moat. Tetragon could build it but won't prioritize.
2. **Kernel-level kill.** BPF LSM + SIGKILL fallback. Parity with Tetragon, differentiator vs the entire pre-install camp.
3. **Privacy boundary.** Anonymizer before any cloud/LLM call. Aqua/Sysdig/CrowdStrike cannot ship this without rewriting their telemetry model. Procurement-blocking for regulated buyers.

If any one of these three erodes, the wedge collapses. Defensive investment goes here first.

---

## 3. Who we sell to (ICP)

We pick three. The rest is noise.

| ICP | Size | Why they buy us | Why incumbents don't fit |
|---|---|---|---|
| Polyglot SaaS on k8s | 50–500 devs | Capability drift across Python+Node+Go is invisible to Snyk and Socket | Snyk = CVE-only; Socket = npm-only |
| Regulated / sovereign cloud | Fintech, healthtech, defense, gov | Anonymizer is procurement-blocking for competitors | Aqua/Sysdig/CrowdStrike send raw telemetry to vendor cloud |
| Cilium / eBPF-fluent shops | Already eBPF-comfortable | We extend what they trust | Snyk has no kernel story; Socket has no runtime |

**Not chasing:** pure-Java Snyk shops, pure-Node startups <20 devs (Socket owns them), F500 SOC teams with $5M EDR budgets (CrowdStrike owns them).

---

## 4. Land → expand path

Bottom-up to land, top-down to expand. Each free tier creates evidence the next buyer cannot ignore.

| Layer | Surface | Tier | Buyer |
|---|---|---|---|
| L1 | `sentinel scan` CLI in CI | Free / OSS | Devs |
| L2 | GitHub Action + Safe-Pin PR bot (private repos) | Paid | Dev lead |
| L3 | Cluster agent (observe-only, ≤N nodes) | Free | Platform eng |
| L4 | Cluster agent (enforce + Safe-Pin auto-PR + dashboard) | Paid per node | Platform eng + AppSec |
| L5 | Multi-cluster + Tier-2 forensics + SSO + sovereign deploy | Enterprise | CISO |

By the time a CISO sees the PRs Safe-Pin opened, the agent is already running. The free tiers are the moat, not the cost.

---

## 5. Pricing & packaging

| Tier | Surface | Price | Notes |
|---|---|---|---|
| Community | CLI + Action + observe-only agent | $0 | OSS license, telemetry-free |
| Team | PR bot in private repos + dashboard | $25/dev/mo | Capability drift in PRs, no runtime kill |
| Cluster | Runtime agent + kill + Tier-2 forensics | $50/node/mo | The core product |
| Enterprise | Multi-cluster + SSO + anonymizer SaaS + sovereign | Custom | Regulated buyers |

**Refused:** per-CVE, per-package, per-finding pricing. That is Snyk's race to the bottom and punishes customers for having large dependency trees.

---

## 6. Open source — open core

| Open (Apache 2.0) | Closed |
|---|---|
| eBPF probes (`agent/`) | Forensics pipeline (`forensics/`) |
| AST scanner (`ast-engine/`) | Safe-Pin auto-PR generator |
| Tier-1 rule classifier (`slm-service/`) | Dashboard (`dashboard/`) |
| CLI + GitHub Action | Multi-cluster control plane (`saas-control-plane/`) |
| Helm chart (community values) | Hosted SaaS + sovereign deploy mode |

Open-source is oxygen against Falco/Tetragon's "we already run them" objection. The closed layer is where value is extracted. Anything we open should still pass the test: *does this widen the wedge, and is it cheap for us to give away?*

---

## 7. Four-quarter roadmap

| Quarter | Theme | Deliverables (Linear milestone) |
|---|---|---|
| **Q3 2026** | Land vector | CI scanner (OSV + drift + structural hash + typosquat + CLI + GitHub Action). OSS the CLI + Action under Apache 2.0. Blog the xz / event-stream / lottie replays. |
| **Q4 2026** | Polyglot depth | Tree-sitter for Go/Java/Rust (SEN-14). Tighten package-to-syscall attribution accuracy to ≥95% on the corpus. Two design-partner clusters live in observe-mode. |
| **Q1 2027** | Corpus moat | Anonymized package-misbehavior dataset feeding Tier-1 retraining (this is the long-term defensibility). Replace placeholder Tier-1 with a security-aware classifier distilled on the corpus. |
| **Q2 2027** | Enterprise distribution | Hosted Sentinel SaaS for orgs that will not self-host. Sovereign deploy mode (anonymizer-only, no upstream telemetry). KubeCon CFP. |

Each milestone exists as a Linear milestone with the same name. Tickets in those milestones must defend a wedge.

---

## 8. What we will not do (the discipline list)

These are NOT in the backlog by design. Every quarter the pressure to add them grows; every quarter we hold the line.

- ❌ Windows agent (not before $20M ARR)
- ❌ Container image scanning (customers keep Trivy/Grype)
- ❌ Posture / compliance scanning (customers keep Wiz/Aqua)
- ❌ IaC scanning (customers keep Checkov)
- ❌ Secrets scanning (customers keep Gitleaks/TruffleHog)
- ❌ SIEM connectors v1 (Splunk integration is a 12-month rathole)
- ❌ Sell to SOC analysts (we sell to platform eng + AppSec)
- ❌ Per-CVE / per-package / per-finding pricing
- ❌ Compete on CVE count (we catch what OSV misses, not the same CVEs faster)

Every "no" defends the wedge. Every "yes" here makes us look more like Aqua and less like the thing we should be.

---

## 9. KPIs that prove the strategy is working

Vanity metrics lie. These four don't.

| KPI | Target | What it measures |
|---|---|---|
| % Safe-Pin PRs merged within 7 days | ≥ 40% | Developer trust in our suggestions |
| % runtime kills where the package was also flagged pre-install | ≥ 60% | The 3-gate story holding |
| # packages flagged before OSV files a CVE | ≥ 1/month per design-partner cluster | Pre-CVE detection — the marquee marketing number |
| Anonymizer cited as deal-closer in % of paid ACV | ≥ 20% | Whether the privacy story actually closes deals |
| Time from agent install → first true-positive kill | ≤ 14 days | Land-quality |

Instrumentation for the first four is a Q3 2026 deliverable (Linear: SEN-instrumentation). If after two quarters live with design partners these numbers don't trend up, the strategy is wrong and we revisit.

---

## 10. The three bets — falsify in this order

1. **The polyglot package-to-syscall link is real defensible tech, not marketing.** Falsified by: attribution accuracy <90% on the corpus after Q4 2026. *(Current state: the accuracy harness is live in CI on a real x86_64 kernel; the agent builds and its BPF programs load + verify, but the first measured baseline is **0%** — closing that to ≥95% is the Bet-1 engineering track. See [docs/wedge-1-accuracy.md](docs/wedge-1-accuracy.md).)*
2. **The privacy boundary closes deals, not just procurement forms.** Falsified by: <20% of paid ACV in Q1 2027 cites it.
3. **Open core + bottom-up dev adoption + closed forensics + per-node enterprise is the right packaging.** Falsified by: <500 GitHub stars on the OSS CLI by end of Q3 2026, or <5 paid Cluster-tier conversions by end of Q1 2027.

Each bet is cheap to falsify. Bet 1 is cheapest — ship the corpus attribution test harness in Q3 2026.

---

## 11. Competitive read

Full teardown in [docs/competitive-refinement.md](docs/competitive-refinement.md) (Sentinel vs Socket/Snyk/Endor/Phylum/Falco/Tetragon/Aqua/Sysdig); forward-looking expansion competition in [VISION.md §4](VISION.md). One-line summary:

> Pre-install vendors see the package but not the syscall. Runtime vendors see the syscall but not the package. Platform vendors have breadth, not depth. **Sentinel is the only product that links the npm/pypi/maven package to the kernel event it caused, kills the misbehavior, and ships the forensics through a privacy boundary.**

If that line does not survive a customer call, the product strategy is wrong. If it does, the backlog reflected in Linear is exactly the right set of bets.
