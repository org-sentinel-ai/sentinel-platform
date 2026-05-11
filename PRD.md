# Sentinel — PRD (v0.1)

**Stage:** Pre-build. No code yet.
**Owner:** Founder
**Date:** 2026-05-11

> **Status note (kept for historical record):** This is the original pre-build one-pager. The product has since shipped well past this scope — including AI post-mortems, the What-If Simulator, and air-gapped deployments that this doc explicitly excluded from v1. See [IMPLEMENTATION_STATUS.md](IMPLEMENTATION_STATUS.md) for what is actually built and [Sentinel-PRD.md](Sentinel-PRD.md) for the architectural intent.

---

## 1. The Problem

Modern startups install hundreds of open-source packages from npm, PyPI, and similar registries. A surprising number of these packages are either malicious from day one (typosquats, dependency confusion) or get compromised later (maintainer account takeover, protestware updates).

Today, by the time anyone notices, the malicious code has already run in production — credentials are leaked, data is exfiltrated, or money is moved. The existing tools (Snyk, Dependabot, GitHub alerts) only tell you about packages with a published CVE, which is usually weeks too late.

This problem is getting worse because AI coding agents (Cursor, Claude Code, Devin) are merging new dependencies faster than humans can review them.

## 2. Who It's For

**Early adopter:** A small AI startup (10–50 engineers), Python and Node-heavy stack, on AWS / Kubernetes, where the founders care personally about security but don't have a dedicated security team yet.

**Buyer:** Founding engineer, head of platform, or technical CTO. Not a CISO. They self-serve, install in an afternoon, and pay with a credit card.

## 3. What We're Building

Sentinel watches what your dependencies actually *do* at runtime — not what a CVE database says about them. If a package starts doing something it has no business doing (a logging library reaching out to an unknown IP, a YAML parser reading `/etc/passwd`), Sentinel flags it, optionally blocks it, and opens a PR to swap it for a safe version.

Three pieces:

1. **A small agent** the customer installs in their cluster. It watches what each running package is doing.
2. **A web dashboard** that shows which services and dependencies are involved, and what risk they pose.
3. **A GitHub bot** that opens fix-it PRs when something looks wrong.

## 4. What v1 Actually Has to Do

The bar for the first version is intentionally low. We need to prove one thing: that we can detect a known-bad package doing something bad, in a real customer environment, and show it on a screen they trust.

**Must have:**
- Install in under 30 minutes via a Helm chart.
- Detect when a Python or Node.js package makes a network call to a destination it has never called before.
- Show this on a dashboard — which service, which package, which destination.
- Send a Slack alert.

**Nice to have (v1.1+):**
- Auto-blocking the bad call (not the network alert).
- GitHub PRs that pin to a known-safe version.
- Visual blast radius (which other services are downstream).
- Support for Go, Java, Rust.

**Explicitly not in v1:**
- AI-generated post-mortems.
- A "what-if" simulator.
- On-prem / air-gapped deployments.
- Anything that requires a sales call to install.

## 5. Why Now / Why Us

- AI coding agents have made dependency churn far worse in the last 12 months.
- eBPF is finally mature enough that we can watch runtime behavior without slowing things down or asking the customer to modify their code.
- Existing tools (Snyk, Wiz) are aimed at large enterprises with security teams. Nothing serves the 20-person AI startup.

We have the right background to build the agent piece and the dashboard piece. We do not yet have the right background for selling into Fortune 500 — and that's fine, because we're not going there in year one.

## 6. The First 90 Days

| Week | Goal |
|---|---|
| 1–4 | Landing page + 10 customer interviews. Validate that pain is real and budget exists. |
| 5–8 | Build the smallest possible agent that detects unexpected network calls from a Python process. |
| 9–10 | Build the dashboard (list view, no graph yet). |
| 11–12 | Find one design partner willing to run it on a staging cluster. Get one real detection. |

## 7. What Could Kill This

- **Nobody pays for prevention** until they've been burned. We need to find customers who have already been burned, or are paranoid enough.
- **False positives.** If we cry wolf, the agent gets uninstalled in a week. The bar for blocking anything in production is very high.
- **Bigger players move first.** Snyk or GitHub could ship a runtime add-on. Our advantage is speed and focus.

## 8. Open Questions

- Do we charge per service, per cluster, or flat-rate? (Lean toward flat-rate to start — easier to sell.)
- Open-source the agent or keep it closed? (Lean toward open-source — builds trust faster than marketing can.)
- Do we need a SOC2 report before our first paid customer? (Probably yes for fintech; probably no for AI startups.)

---

*This is a working document. Update it when reality disagrees with it.*
