# Competitive Refinement Roadmap

Derived from a multi-agent teardown (2026-06) of Sentinel vs Socket, Snyk, Endor,
Phylum, Falco, Tetragon, Aqua, Sysdig — each grounded in the actual codebase and
adversarially verified against the three wedges in [STRATEGY.md](../STRATEGY.md):
**(1) package→syscall linkage, (2) kernel kill, (3) privacy boundary.**

## The competitive read

Sentinel's three wedges are architecturally real and structurally non-copyable —
no competitor owns both the pre-install AST half and the polyglot kernel-attribution
half, and none ships a deterministic scrub-before-LLM boundary. **But the moats were
under-instrumented at exactly the points where they convert**, and in two cases were
defeated by our own shipped code. The work below fixes that: make the moats we already
built actually *fire, ship, and show up in buyer-facing output*.

## Shipped (this pass)

| Refinement | Wedge | What it closes | Commit |
|---|---|---|---|
| Anonymizer fail-closed — no raw entity reaches Tier-2 LLM | privacy | Our own code leaked `summary`/`blast_radius`/`namespace`/`event_id` to Claude+Gemini, violating the PRD invariant the regulated/sovereign ICP buys us for | `a7229c2` |
| Live capability-drift — baseline resolver + runtime-syscall linkage | linkage | The marquee pre-CVE signal was dead (empty `fromVersion` → zero deltas) and ungated (hardcoded MEDIUM under a HIGH gate) | `9723f46` |
| Linkage-aware PR comment in `sentinel-scan` | linkage / land-vector | Counters Socket's strongest axis (in-PR comment quality) with the one thing a registry-only scanner can't print: the runtime-kill linkage | `477c883` |

## Big bets (need approval — L effort, some real-kernel-blocked)

1. **Wire `sir/divergence` end-to-end (xz-class detector).** The structural-hash
   diff that catches "payload in the published tarball, absent from the git tag" is
   built and unit-tested but wired to nothing. Doing it *right* needs a package→
   upstream-repo resolver (PyPI `project_urls` / npm `repository`) + git-tag tarball
   fetch + sdist↔repo path normalization for false-positive suppression. **De-risk:**
   ship a `--baseline-source <dir>` operator-supplied path first (M), then auto VCS
   resolution (L). Registry-trusting scanners (everyone else) structurally cannot
   reproduce this.

2. **Wire the full kernel kill-chain.** `PolicyMap::sync_to_bpf` is a no-op stub, the
   gRPC `WatchPolicies` consumer is a stub, and `PolicyMap::upsert/revoke` are only
   called under `#[cfg(test)]`. The KILL wedge is claimed at parity with Tetragon but
   **cannot actually block today** — gate 3 of the 3-gate pipeline is observational.
   Validatable only on a real kernel (blocked in sandbox); the riskiest item.

3. **Feed the static signal into the Tier-1 gate.** `SlmFeatures.freshness_days` and
   `struct_hash` are hardcoded `0`/`""`; the runtime gate scores on `dst_class` + a
   constant syscall trigram only, throwing away the package identity it worked to
   attribute. Needs a control-plane `GET /api/v1/package-signal` endpoint sourced from
   ast-engine. Fail-open preserved.

**L1 distribution gap (separate, blocking adoption):** the blog posts promise
`@sentinel-ai/cli` (npm) and `sentinel.dev/install.sh`, neither of which exists; the
Action compiles the Go binary inline. Until the scan CLI ships as a real npm/brew/
binary release, the CLI-side quick wins reach an audience of zero outside the repo.

## Explicit non-recommendations (discipline)

- **Install-time npm-postinstall interception** (Socket/Phylum's model) — the ICP
  STRATEGY.md deliberately concedes; our value is at L3/L4 (cluster agent).
- **Compete on CVE breadth / curated vuln DB** — explicit non-goal; OSV passthrough is
  a deliberate tie.
- **Static reachability / tree-sitter call-graph to match Endor** — deferred by design;
  our answer is *runtime* reachability (we observe, they infer).
- **Pre-install malicious-behavior corpus / cross-customer threat feed** (Socket/Sysdig)
  — requires the raw aggregation our privacy wedge exists to prevent.
- **Posture / CSPM / IaC / secrets / image scanning / Windows agents / SIEM** — all on
  the discipline non-goals list; they win consolidation RFPs we deliberately don't play.
