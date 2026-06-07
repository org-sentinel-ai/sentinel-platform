---
title: "Corpus Replay: event-stream Hidden-Import Drift"
description: "How Sentinel would have detected the event-stream backdoor before it stole Bitcoin from Copay wallets."
tags: [corpus, replay, event-stream, drift]
---

In September 2018, the popular npm package `event-stream` was compromised when a new maintainer (`right9ctrl`) added a hidden dependency on `flatmap-stream`. The payload targeted the Copay Bitcoin wallet and exfiltrated private keys.

## Attack Recap

- `event-stream@3.3.6` contained a minified `flatmap-stream` payload hidden in the `data` property of a package dependency.
- The payload decrypted and executed only when the surrounding application matched specific conditions (Copay's build pipeline).
- It went undetected for two months, affecting thousands of downstream projects.

## How Sentinel Would Catch It

Sentinel's AST engine parses lockfiles and builds a **Sentinel-IR (SIR)** property graph. When `event-stream@3.3.6` was published, the SIR would have revealed:

1. **Capability drift**: `event-stream` historically declared zero network or crypto capabilities. The new version introduced `NETWORK_EGRESS` and `CRYPTO_PRIMITIVE` edges.
2. **Hidden import graph**: The `flatmap-stream` dependency was not present in the GitHub source tag but appeared in the published tarball — a lockfile parse + structural hash mismatch.
3. **Novelty flag**: A package with 2M+ weekly downloads suddenly gaining crypto capabilities in a patch version triggers the 14-day novelty window with severity `CRITICAL`.

## Realistic CLI Output

```bash
$ sentinel scan --lockfile package-lock.json
[DRIFT] event-stream@3.3.4 → event-stream@3.3.6
  Ecosystem:    npm
  Capability drift: +NETWORK_EGRESS, +CRYPTO_PRIMITIVE
  Structural hash:  MISMATCH (confidence: 0.97)
  Hidden import:    flatmap-stream (not in source tag)
  Safe version:     event-stream@3.3.4
  Action:           BLOCK recommended — capability drift in patch release
```

## One-Line Install

```bash
npm install -g @sentinel-ai/cli && sentinel scan --lockfile package-lock.json
```

Capability drift catches what CVE databases miss: the moment a trusted package starts doing something it was never allowed to do.
