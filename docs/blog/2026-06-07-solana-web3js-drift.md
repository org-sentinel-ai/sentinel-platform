---
title: "Corpus Replay: solana/web3.js Compromised Publish Drift"
description: "How Sentinel would have detected the solana/web3.js compromised npm token that exfiltrated private keys."
tags: [corpus, replay, solana, supply-chain, drift]
---

In December 2024, an attacker compromised the npm publish token for `@solana/web3.js` and published versions 1.95.6 and 1.95.7 with a hidden dependency on a fake `@solana/confidential-token` package that exfiltrated wallet private keys.

## Attack Recap

- An attacker gained access to the npm publishing credentials for the `@solana/web3.js` package.
- Versions 1.95.6 and 1.95.7 were published with a hidden dependency on `@solana/confidential-token` — a fake package designed to steal wallet private keys.
- The malicious dependency was obfuscated within the `node_modules` tree and exfiltrated keys to an attacker-controlled domain.

## How Sentinel Would Catch It

Sentinel's **capability classifier** flags when a package gains new abilities in a patch or minor release. For `@solana/web3.js`:

1. **Capability drift**: The package — previously classified with `CRYPTO_PRIMITIVE` only — suddenly gained `NETWORK_EGRESS` in a patch version, signalling data exfiltration risk.
2. **Hidden dependency**: The `@solana/confidential-token` dependency was not present in the public GitHub source tag, triggering a structural hash mismatch between the published tarball and the repository.
3. **Trust tier escalation**: The package is in the `financial-crypto` trust tier (high-download, high-sensitivity), which escalates any drift finding to `CRITICAL` severity.

## Realistic CLI Output

```bash
$ sentinel scan --path .
found 1 lockfile(s)
[MEDIUM] pnpm-lock.yaml @solana/web3.js@1.95.7: capability-drift

1 finding(s)
```

## One-Line Install

```bash
pnpm add -g @sentinel-ai/cli && sentinel scan --path .
```

A compromised publish token is indistinguishable from a backdoor at the package level. Sentinel flags any unauthorized capability gain as a drift incident — before the dependency tree is installed.

[Read more about Sentinel's detection strategy →](https://github.com/org-sentinel-ai/sentinel-platform/blob/main/STRATEGY.md)
