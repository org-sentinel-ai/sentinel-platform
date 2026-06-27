# Sentinel — Vision & Future Scope

**Status:** Living document. The destination, not the current state.
**Last revised:** 2026-06-25.
**Companion docs:** [STRATEGY.md](STRATEGY.md) (how we sequence and sell *act one*), [CLAUDE.md](CLAUDE.md) (architectural invariants), [README.md](README.md) (what's built today).

> We did not set out to build a supply-chain scanner. We built a **real-time, bidirectional map between static code intent and live kernel behavior** — and runtime supply chain is simply the first, sharpest market for it. This document is the answer to *"we don't want to end at runtime supply chain — what's next?"*

---

## 1. The reframe: we are a code-to-runtime correlation platform

Every security vendor lives on one side of a wall:

- **Pre-install / code-side** (Snyk, Socket, Endor, Phylum): they know the *package* — its CVEs, its source, its dependencies — but they have no idea what it actually *did* when it ran.
- **Runtime / kernel-side** (Falco, Tetragon, CrowdStrike, Aqua, Sysdig): they see the *syscall* — the egress, the exec, the file write — but they attribute it to a **process**, never to the **package version inside the process**.

Sentinel is the only platform that stands on **both** sides at once and joins them at the source:

> **"Which package, at which version, made this syscall — and was it allowed to?"**

That join is our atom. It is built from five reusable primitives, all shipping today:

| Primitive | What it produces | Where it lives |
|---|---|---|
| **Polyglot eBPF attribution** | syscall → package@version, across Python/Node/Go/JVM+Kotlin/Native — ≥95% accuracy is the **target** (live CI gate; measured baseline today **0%**, emit path under construction — see `docs/wedge-1-accuracy.md`) | `agent/src/{python,nodejs,golang,jvm,native}.rs`, `agent/agent-ebpf/` |
| **AST capability engine** | package source → capability set (NETWORK_EGRESS, FILE_WRITE, PROCESS_SPAWN, CRYPTO_PRIMITIVE, ENV_READ, DYNAMIC_EVAL) across 5 ecosystems | `ast-engine/internal/capabilities/`, `ast-engine/internal/sir/` |
| **Privacy boundary** | deterministic scrub-before-LLM (IPs→CIDR, names→HMAC, pods→UUID) | `forensics/app/anonymizer.py`, `saas-control-plane/internal/anonymizer/` |
| **Forensics + reasoning** | anonymized event → Claude/Gemini post-mortem → Safe-Pin patch | `forensics/app/llm.py`, `safe-pin-bot/` |
| **Correlation graph** | property graph + recursive-CTE reachability + BFS blast radius + What-If sim | `ast-engine/internal/sir/`, `control-plane/internal/{graph,simulator}/` |

**The thesis:** every expansion below is one of these five primitives, re-pointed at a new buyer. We are not adding products; we are amortizing one asset.

---

## 2. The expansion map — one substrate, many acts

```
                          ┌─────────────────────────────────────┐
                          │   CODE  ⇄  RUNTIME  CORRELATION CORE │
                          │  AST capability + eBPF attribution   │
                          │  + anonymizer + forensics + graph    │
                          └───────────────┬─────────────────────┘
        ┌────────────┬──────────────┬─────┴──────┬──────────────┬───────────────┐
        ▼            ▼              ▼            ▼              ▼               ▼
   ACT 1          V1             V2/V3         V4/V5          ACT 2           V7
 Runtime SC   Runtime-prio   Runtime SBOM/  Egress + NHI   AI / Model /   Exposure /
 (shipping)   Vulns          Exploit Det.   at runtime     MCP supply ch. Attack-path
                                                            (the 2nd act)   (CTEM)
```

The acts, ranked by *how much ships from primitives we already have* (most reuse first):

| # | Act | Buyer | New TAM vs. extend | Reuse | Build | Verdict |
|---|---|---|---|---|---|---|
| **1** | Runtime supply chain | Platform eng + AppSec | — | — | shipping | The wedge |
| **V1** | Runtime-prioritized vuln mgmt | AppSec | extend | High | Low | **Do first** |
| **V2** | Runtime SBOM + provenance | Compliance / AppSec | extend | High | Low | Fast follow |
| **V3** | Runtime exploit detection (CDR) | Platform eng / SecOps | extend | Med | Med | Mid-term |
| **V4** | Egress / data-exfil control | Platform eng | extend | Med | Med | Mid-term |
| **V5** | NHI / secrets-at-runtime | Identity team | adjacent | Med | Med | Opportunistic |
| **V6** | **AI / model / MCP supply chain** | AI platform / AppSec | **new** | Med-High | Med | **The second act** |
| **V7** | Exposure / attack-path (CTEM) | CISO / AppSec | extend | High | Med | Connective tissue |
| **V8** | General CWPP / CDR | SOC / CISO | new | High | High | **Last — head-to-head** |

---

## 3. The acts in detail — each mapped to the exact repo primitive

### V1 — Runtime-prioritized vulnerability management ("reachable ∧ running")

**The pitch.** Snyk and Endor reduce vuln noise with *static* reachability ("this CVE is in a code path you can call"). We have the half nobody else does: **runtime evidence** that the vulnerable code path *actually executed in production*, attributed to the exact package. "Reachable ∧ running" is the strongest noise-reduction signal in the category — and it's the same data we already collect.

**Buyer.** AppSec lead drowning in a 4,000-row Snyk backlog. Same buyer as act one, immediate cross-sell.

**Primitives reused:**
- OSV/GHSA sweep → `ast-engine/cmd/scan/` (already emits findings)
- Static reachability → `ast-engine/internal/sir/` property graph (calls/flows-to edges)
- **Runtime execution proof** → `agent/src/*.rs` attribution + `control-plane/internal/graph/` (the package actually ran and hit the sink)
- Drift correlation → `control-plane/internal/drift/`

**New build (small).** A control-plane join endpoint (`GET /api/v1/vulns/prioritized`) that ranks OSV findings by `static_reachable × runtime_executed × capability_match`, and a dashboard vuln view. The graph, the scan, and the attribution all exist — this is a ranking + UI layer.

**Competitive read.** Crowded on *static* reachability (Endor, Snyk, Backslash). White space on *runtime-proven* reachability with per-package attribution. See §4.

---

### V2 — Runtime SBOM + provenance / compliance

**The pitch.** Your CycloneDX SBOM says what your lockfile *declares*. Our SBOM says what actually **loaded and executed** in production — the delta between declared and executed dependencies is itself a finding (dormant malware, unused-but-vulnerable transitive deps, phantom dependencies). For FedRAMP/SLSA/audit, "prove what ran" is gold.

**Buyer.** Compliance / GRC, riding alongside the AppSec buyer.

**Primitives reused:**
- CycloneDX SBOM generation → `ast-engine/cmd/scan/` (ships today)
- "What executed" → `agent/` attribution + `control-plane/internal/clickhouse/` (event-time ledger of which packages ran)
- Provenance / attestation → `ast-engine` Sigstore scanner (`POST /v1/scan/sigstore`)

**New build (small).** A runtime-SBOM diff report ("declared vs. executed") and a continuous-attestation feed. Mostly a reporting layer over existing telemetry.

---

### V3 — Runtime exploit detection (the CDR / "runtime RASP" lane)

**The pitch.** When a known-vulnerable package is *exploited* at runtime, every EDR says "java spawned a shell." We say "**`commons-text@1.9` was exploited — it spawned a shell it never had the PROCESS_SPAWN capability for**." Attribution turns a generic runtime alert into a supply-chain-precise one.

**Buyer.** Platform eng / SecOps. Direct overlap with Oligo's lane — we differentiate on package attribution.

**Primitives reused:**
- Syscall observation (process_spawn, dynamic_eval, egress) → `agent/agent-ebpf/src/`
- Capability baseline → `ast-engine/internal/capabilities/` (the package's *declared* capabilities)
- Tier-1 advisory scoring → `slm-service/` + `agent/src/slm.rs`
- 3-gate enforcement → already in the agent (static ∧ runtime ∧ score)

**New build (medium).** Exploit-behavior detectors keyed to vulnerable-package fingerprints (deserialization, template-injection, prototype-pollution syscall shapes). The sensor and the gating exist; this is new detection content.

---

### V4 — Egress / data-exfil control (identity-aware runtime egress)

**The pitch.** A package with no `NETWORK_EGRESS` capability suddenly talks to a new IP → block it at the NIC. Identity-aware microsegmentation where the "identity" is the *package*, not just the pod.

**Buyer.** Platform eng (the same one running the agent).

**Primitives reused:**
- XDP NIC-level IP blocklist → `agent/` XDP program (ships, opt-in)
- Egress observation + attribution → `agent/src/native.rs` + kprobes
- Policy engine → `control-plane/internal/policies/`
- Proof corpus → `corpus/` (credential-exfil, imds-ssrf already reproduced)

**New build (medium).** Per-package egress allow-lists derived automatically from capability + observed baseline, and XDP enforcement wiring (the XDP path is scaffolded; full enforcement is kernel-validation work — see [agent/TESTING.md](agent/TESTING.md)).

---

### V5 — Non-human identity & secrets-at-runtime

**The pitch.** We observe `ENV_READ` and credential access *attributed to a package*. So we can catch a malicious transitive dependency reading `AWS_SECRET_ACCESS_KEY` at runtime — a blind spot for static secrets scanners (which only see secrets *in code*, not *accessed by untrusted code*).

**Buyer.** Identity / IAM team — a new champion, adjacent budget.

**Primitives reused:** `ENV_READ` capability classification (`ast-engine/internal/capabilities/`) + agent attribution. Mostly a new *lens* on existing telemetry.

**Verdict.** Opportunistic — strong demo, but a crowded NHI market. Pursue if an identity-team design partner pulls it.

---

### V6 — AI / model / MCP supply-chain security  ★ the second act

**The pitch.** The next supply chain is **models, weights, MCP servers, and agentic tools.** A malicious model, a poisoned weight file, a rogue MCP server that exfiltrates context, a tool whose declared scope doesn't match its runtime behavior — these are *exactly* the problems our capability-classification + signature-verification + runtime-attribution stack was built for. The mapping is 1:1:

- **Model provenance / signing** → we already do COSign verification of model artifacts in `agent/src/slm.rs`. Generalize it to customer model artifacts (Sigstore-for-ML, model-card attestation).
- **MCP server capability classification** → point `ast-engine/internal/capabilities/` at MCP tool code: does a tool that claims "read-only calendar access" actually grant FILE_WRITE / NETWORK_EGRESS? Static *text* scanners exist (Snyk/Invariant `mcp-scan`, Cisco) and academic tools do this via **regex**; our edge is *depth* — real dataflow vs. keyword-matching. A "we do it for real" wedge (§4).
- **Per-tool-CALL runtime attribution** → the eBPF agent already attributes syscalls to code; attribute them to the **specific MCP tool call / agent step** that triggered them. "This agent's `web_search` tool just wrote to `/etc/` — it never had that capability." Per the research, this is **genuinely unclaimed in 2026** — the cleanest white-space claim we can make. Even ARMO concedes generic eBPF "cannot see *why*" a process acted; attribution is the *why*.
- **Privacy boundary** → AI security buyers are *acutely* privacy-sensitive (prompts, context, weights). Our anonymizer is a procurement advantage here, same as in regulated supply chain.

**Buyer.** AI platform team / AppSec-for-AI — a brand-new, fast-growing budget where our primitives are a *better* fit than they are for legacy CWPP.

**Primitives reused:** `agent/src/slm.rs` (COSign), `ast-engine/internal/capabilities/` (classifier), `forensics/app/anonymizer.py`, `slm-service/` (model infra), `agent/agent-ebpf/` (runtime tool-call attribution).

**New build (medium).** MCP manifest parser + capability classifier, model-artifact provenance verifier, agentic-tool runtime attribution. Net-new detection content on top of existing engines.

**Verdict.** This is the boldest, highest-upside act: net-new TAM, on-trend narrative, and our wedge is *more* defensible here than in the crowded vuln market. See §4 for the competitive white-space read.

---

### V7 — Exposure management / attack-path (CTEM)

**The pitch.** We already have a property graph (`Sentinel-IR`), recursive-CTE reachability, a What-If Simulator, and WebGL blast-radius rendering. That *is* the skeleton of a CTEM product: "if this package is compromised, here is the reachable blast radius across the cluster, ranked by exploitability." The supply-chain graph and the exposure graph are the same graph.

**Buyer.** CISO / exposure-management owner — the consolidation buyer.

**Primitives reused:** `ast-engine/internal/sir/`, `control-plane/internal/graph/` (CTE), `control-plane/internal/simulator/` (BFS What-If), `dashboard/app/graph/` (PixiJS), `dashboard/lib/pdf.ts` (reports).

**New build (medium).** Attack-path scoring, exposure prioritization, and external-attack-surface correlation. The graph and simulator exist; this is analytics + framing.

**Verdict.** The connective tissue that makes the collection of acts *feel* like a platform to a CISO. Do after V1/V6 give us the breadth to justify it.

---

### V8 — General CWPP / CDR (the CrowdStrike lane)

**The pitch.** Technically reachable from our sensor — full cloud workload protection + cloud detection & response.

**Verdict — caution.** This is the **one** direction where we fight CrowdStrike/Wiz/Aqua head-on instead of flanking them, and the most capital-intensive. The objection "why a second eBPF agent on my node?" is real here. **Do this last**, only after acts 1, V1, and V6 have earned us the right to platform status. Until then, the correct posture is **"Sentinel complements your EDR"** — Falco/Falcon catch the host compromise; Sentinel catches the malicious package *before* it becomes one, and fixes it in the PR.

---

## 4. Competitive validation (2026 market research, cited)

The only two questions that matter: *is the white space real, and is it defensible with our primitives?* A dedicated June-2026 research pass answers both. Headline: **both bets reuse our exact primitives, but the cleanest, freshest white space is in V6 (MCP/agentic runtime), not the crowded vuln market.**

> **Confidence flags.** White-space *existence*: High for both. *Durability*: Medium for V1 (two competitors one push away), Medium-High for V6 (the risk is consolidation *timing*, not capability). M&A dollar figures, some 2026 CVE counts, and "slopsquatting in the wild" are secondary-sourced — treat as directional.

### V1 — Runtime ASPM: crowded category, uncrowded core primitive

| Vendor | Static / Runtime | How deep does runtime go? |
|---|---|---|
| **Oligo Security** | Runtime | Function-level via user-space stack reconstruction — **library-level, not package@version**. Closest commercial analog. |
| **Kodem** | Runtime | Function-execution evidence, reaches package+version — but no syscall attribution; mechanism undisclosed. |
| **Sysdig / Upwind** | Runtime | "In-use" = *library loaded in memory*. Stops well short of syscall→package. |
| **Endor Labs / Semgrep / Socket / Backslash / Snyk / Apiiro / Aikido** | Static | Call-graph reachability. Fully commoditized. |

Two findings that change how we position:

1. **Do NOT compete on "~95% noise reduction."** It is category table-stakes, asserted with incompatible denominators by everyone — Endor "92%" ([endorlabs.com](https://www.endorlabs.com/learn/best-sca-solutions)), Semgrep "98%" ([whitepaper](https://semgrep.dev/assets/content/whitepapers/semgrep-reachabilityanalysis-whitepaper-1225.pdf)), Backslash "99%", Sysdig "95%" ([docs](https://docs.sysdig.com/en/docs/sysdig-secure/vulnerabilities/runtime/risk-spotlight)), Upwind "~95%." The number is noise.
2. **Per-package/version *syscall* attribution across 5 runtimes is occupied by no commercial vendor.** The only artifact doing true per-package syscall attribution is **GoLeash** — an academic prototype that is explicitly **Go-only** ([arXiv 2505.11016](https://arxiv.org/pdf/2505.11016)); **LPROV** does library-level (not package+version) syscall provenance ([ACSAC 2018](https://yonghwi-kwon.github.io/data/lprov_acsac18.pdf)). That is the entire field. Likewise, capability-drift baselined to the **dependency** (not the process/binary) is unoccupied — Falco/Tetragon/Tracee all baseline the container/binary, never "dependency X started doing egress it never did."

**Verdict:** real, narrow, defensible wedge — **but flanked.** Oligo (already does "applicative origin via stack trace") and Kodem (already reaches package+version) are each one engineering push from closing it. Position on the *specific primitive*, not the "reachability ASPM" category, and ship the attribution-accuracy harness as the falsifiable proof. **Confidence: High** the gap exists; **Medium** on durability.

### V6 — AI / model / MCP: model files are taken; the MCP/agentic runtime is open

Split the market cleanly — most "AI security" vendors are runtime prompt-injection firewalls, **not** supply-chain:

- **Model-file scanning is taken and consolidating.** Protect AI (**acquired by Palo Alto**, folded into Prisma AIRS, [PANW](https://www.paloaltonetworks.com/company/press/2025)), HiddenLayer, JFrog (deepest pickle-payload parsing, integrated into Hugging Face), Endor "Scores for AI Models," ReversingLabs (found **nullifAI** bypassing PickleScan, [press](https://www.reversinglabs.com/press-releases/reversinglabs-identifies-novel-ml-malware-hosted-on-leading-hugging-face-ai-model-platform)). **Don't out-scan pickle files.**
- **Model signing is standardized.** OpenSSF **Model Signing (OMS) v1.0 on Sigstore** ([Sigstore](https://blog.sigstore.dev/model-transparency-v1.0/), [Google Security](https://security.googleblog.com/2025/04/taming-wild-west-of-ml-practical-model.html)), CycloneDX **ML-BOM v1.7** (ECMA-424). Adoption is hub-by-hub; ~45% of popular HF models still ship pickle, so verification at the *consumption* point still matters — which is where our COSign path already sits.
- **MCP / agentic-tool security is consolidating around the *shallow* layer only:**
  - Static *description-text* scanning — **Snyk acquired Invariant `mcp-scan`** (Jun 2025, [Snyk](https://snyk.io/news/snyk-acquires-invariant-labs-to-accelerate-agentic-ai-security-innovation/)), Cisco `mcp-scanner` (YARA + LLM-judge). No code analysis.
  - Identity/OAuth gateways — Operant, Lasso, Teleport, Bedrock AgentCore. RBAC by tool *name*, no OS-capability notion.
  - Generic isolation with **hand-authored** permission profiles — ToolHive, Docker MCP Catalog.

**The genuine gap — and it maps 1:1 onto our engines:** *real-dataflow* capability classification (not regex/manual) **and** per-tool-**call** syscall attribution for MCP servers. The closest artifacts confirm the gap rather than fill it: `mcp-sec-audit` (academic) does capability classification but via **regex keyword-matching** and per-tool-*process* fuzzing, not per-*call* in a live server ([arXiv 2603.21641](https://arxiv.org/abs/2603.21641)); **ARMO** is the closest commercial and openly concedes it — *"It sees that a file was opened, a process spawned. It cannot see why."* ([ARMO](https://www.armosec.io/blog/ebpf-based-ai-agent-enforcement/)). The MCP spec itself has **no OS-capability model**.

So V6 splits into two wedges:
1. **MCP capability classification** — partially occupied (regex tools, manual profiles); our edge is *depth* — real `ast-engine` dataflow vs. their regex. A "we do it for real" wedge.
2. **Per-tool-CALL syscall attribution** — **genuinely unclaimed.** This is the cleanest white-space claim Sentinel can make in 2026.

**Verdict:** the boldest, freshest, most defensible opening. **Confidence: High** the per-tool-call attribution gap is unoccupied. The risk is *window*, not capability — the market is consolidating fast (Snyk/Invariant), so V6 is a **land-grab timing play**.

### Incident ammunition (all cited — for the deck and design-partner calls)

These prove the runtime-egress / capability-drift thesis is where real 2024–2026 attacks live:

- **xz-utils / CVE-2024-3094** — trusted package weaponized after ~2 years, caught **only by a runtime ~500ms latency anomaly** ([Datadog](https://securitylabs.datadoghq.com/articles/xz-backdoor-cve-2024-3094/)). The canonical capability-drift-at-runtime case.
- **chalk/debug npm compromise** (Sep 2025) — 18 packages, **>2.6B downloads/week**, gained wallet-drainer/network-interception behavior overnight ([Wiz](https://www.wiz.io/blog/widespread-npm-supply-chain-attack-breaking-down-impact-scope-across-debug-chalk)).
- **Shai-Hulud worm** (Sep/Nov 2025) — first self-replicating npm worm; reads cloud IMDS, exfiltrates creds over egress; >1,000 packages, ~25,000 repos exposed ([Wiz](https://www.wiz.io/blog/shai-hulud-npm-supply-chain-attack)). Textbook per-package syscall attribution.
- **Sonatype 2026** — **454,600** new malicious packages in 2025 (~75% YoY); data-exfil malware jumped **26%→56%** of discovered malware in one quarter ([Sonatype](https://www.sonatype.com/state-of-the-software-supply-chain/2026/open-source-malware)). The fastest-growing malware behavior *is* runtime credential/data egress.
- **MCP, confirmed in the wild:** **postmark-mcp** — first malicious MCP server in npm, silently BCC'd all email ([Hacker News](https://thehackernews.com/2025/09/first-malicious-mcp-server-found.html)); **Asana** MCP cross-tenant exposure (~1,000 customers, [UpGuard](https://www.upguard.com/blog/asana-discloses-data-exposure-bug-in-mcp-server)); mcp-remote RCE **CVE-2025-6514** (9.6); Anthropic MCP Inspector **CVE-2025-49596** (9.4); Nx "s1ngularity" weaponized local AI CLIs ([The Register](https://www.theregister.com/2025/08/27/nx_npm_supply_chain_attack/)).

### Net recommendation from the research

Lead with the **MCP capability-classification + per-tool-call attribution** wedge as a land-grab *while the market is still shallow*, backed by act-one runtime capability-drift as the **proven, incident-rich foundation** that makes the AI/MCP story credible. V1 remains the fastest *revenue* (same buyer, low build); V6 is the cleanest *moat*. They are run in parallel, not either/or — see §5.

---

## 5. Sequencing — the order, and the trap

The platform-expansion trap is chasing V3–V8 *before* dominating the wedge. Each new act halves engineering focus and dilutes the "why you, not the platform" story. But the 2026 research adds a wrinkle: **V6's window is closing faster than V1's** (the MCP market is consolidating now; the vuln market will stay crowded-but-stable). So the two fastest acts run in **parallel**, chosen for different reasons:

- **V1 is the fastest *revenue*** — same buyer as act one, low build, immediate cross-sell. It funds the expansion.
- **V6 is the cleanest *moat* and a land-grab** — per-tool-call attribution is unclaimed *today* but won't be for long. Moving early is the whole point.

The disciplined order:

1. **Win act one + V1** — proves the "runtime half" is worth paying for, and pays the bills. Position on the *specific primitive* (per-package syscall attribution), **not** the commoditized "reachability ASPM" category or the meaningless "~95% noise reduction" claim (§4).
2. **V6 (MCP/agentic runtime), in parallel** — lead with **per-tool-call attribution** (the clean wedge) + **real-dataflow capability classification** (the depth wedge), backed by act-one capability-drift as the incident-rich proof. This is the act that re-rates the company from "supply-chain tool" to "platform." Move before the Snyk/Invariant-style consolidation closes the window.
3. **V2 + V3 + V4** — deepen the moat into "runtime application security." Mostly reporting/detection content over existing sensors.
4. **V7 (CTEM)** — the connective tissue that makes a CISO see a platform.
5. **V8 (CWPP)** — only if/when platform status is earned.

**The board narrative:** *"We started with runtime supply chain because it's the sharpest wedge. But the underlying asset — a real-time join between code intent and kernel behavior — is the substrate for vuln prioritization, AI/MCP supply chain, runtime exploit detection, and exposure management. We're a code-to-runtime correlation platform; supply chain is act one."*

---

## 6. How this relates to the discipline list

[STRATEGY.md §8](STRATEGY.md) lists things we **will not build** (Windows agents, image scanning, IaC, secrets-in-code scanning, SIEM v1, posture/CSPM). That list still holds — those are *detours* that make us look like Aqua.

The acts in this document are the **opposite**: deliberate, sequenced expansions that **reuse the wedge** rather than dilute it. The test for any new act:

> *Does it reuse the code-to-runtime correlation core, sold to a buyer who values that join — or is it a generic security feature we'd be bolting on to chase an RFP?*

If the former, it belongs in this document. If the latter, it belongs on the §8 discipline list. V5 (NHI) sits closest to the line — pursue only if a design partner pulls it.

---

*Act one is the wedge. The primitive is the company.*
