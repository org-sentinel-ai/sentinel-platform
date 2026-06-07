---
title: "Corpus Replay: lottie-player CDN Crypto-Steal Drift"
description: "How Sentinel would have flagged the lottie-player supply-chain attack that used CDN builds to steal crypto wallets."
tags: [corpus, replay, lottie, drift]
---

In early 2024, malicious versions of `lottie-player` and `lottie-web` were published that injected crypto-stealing code into the CDN-served `dist/` builds. Because many users loaded the library directly from CDN, the attack surface was massive and instantaneous.

## Attack Recap

- The attacker published patched versions with obfuscated JavaScript appended to the `dist/lottie-player.min.js` bundle.
- The payload scanned for cryptocurrency wallet extensions and exfiltrated seed phrases to an external domain.
- The GitHub source repository remained clean; only the npm-published tarball and CDN artifacts were poisoned.

## How Sentinel Would Catch It

Sentinel's **structural hash** compares the normalized AST shape of the GitHub source tag against the published artifact. In this case:

1. The `dist/` files in the npm tarball had a structural hash mismatch versus the tagged release on GitHub.
2. The AST engine's regex-based capability scanner detected new `NETWORK_EGRESS` and `DYNAMIC_EVAL` calls inside the minified bundle — capabilities absent from the source tree.
3. The Tier-1 SLM scored the drift envelope at `0.98` (malicious_egress_likely), escalating the drift severity from `WARN` to `BLOCK`.

## Realistic CLI Output

```bash
$ sentinel scan --manifest package.json
[DRIFT] lottie-player@2.0.3 → lottie-player@2.0.4
  Source:       npm (CDN build)
  Structural hash: MISMATCH (dist/lottie-player.min.js)
  New capabilities: NETWORK_EGRESS, DYNAMIC_EVAL
  Expected:     RENDER only
  SLM score:    0.98 (malicious_egress_likely)
  Safe version: lottie-player@2.0.3
  Action:       BLOCK — source/publish mismatch + critical SLM score
```

## One-Line Install

```bash
curl -fsSL https://sentinel.dev/install.sh | sh && sentinel scan --manifest package.json
```

When the CDN build is not the same as the source tag, Sentinel knows — and kills the install before the browser ever loads it.
