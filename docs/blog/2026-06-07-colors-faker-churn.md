---
title: "Corpus Replay: colors/faker Churn Replay"
description: "How Sentinel would have flagged the colors.js and faker.js protestware churn before it broke CI pipelines worldwide."
tags: [corpus, replay, colors, faker, protestware, churn]
---

In January 2022, the maintainer of `colors.js` and `faker.js` intentionally introduced breaking changes — infinite loops and corrupted output — in patch releases. The action was deliberate protestware, but the blast radius was indistinguishable from a supply-chain attack: millions of CI pipelines broke overnight.

## Attack Recap

- `colors@1.4.1` and `colors@1.4.2` printed garbled "LIBERTY" banners and triggered infinite loops.
- `faker@6.6.6` followed the same pattern.
- Because these were patch releases inside widely-transitive dependencies, the breakage propagated through the ecosystem in hours.

## How Sentinel Would Catch It

While not a traditional backdoor, this class of "churn attack" is exactly what Sentinel's **novelty detector** was built for:

1. **Volume anomaly**: A package with 20M+ weekly downloads that historically had stable structural hashes suddenly showed 100% hash churn across all entry points.
2. **Capability explosion**: `colors` — previously classified as `RENDER` only — suddenly gained `PROCESS_SPAWN` (the infinite loop is effectively a denial-of-service primitive).
3. **Novelty window**: The 14-day novelty detector flags any package with a >50% structural hash delta in a patch release as `SUSPICIOUS`, generating an alert before the majority of CI pipelines pull the new version.

## Realistic CLI Output

```bash
$ sentinel scan --lockfile yarn.lock
[NOVELTY] colors@1.4.0 → colors@1.4.2
  Ecosystem:    npm
  Structural churn: 100% (all entry points changed)
  New capabilities: +PROCESS_SPAWN (infinite loop primitive)
  Download volume:  20M+/week
  Novelty window:     14-day critical
  Safe version:       colors@1.4.0
  Action:             HOLD — patch release with full hash churn
```

## One-Line Install

```bash
yarn global add @sentinel-ai/cli && sentinel scan --lockfile yarn.lock
```

Churn is a signal, not just noise. Sentinel's novelty detector treats sudden structural instability as a first-class security event — because the next infinite loop might not be protestware; it might be ransom.
