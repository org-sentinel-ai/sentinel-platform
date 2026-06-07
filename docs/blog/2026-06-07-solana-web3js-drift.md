---
title: "Corpus Replay: solana/web3.js Protestware Drift"
description: "How Sentinel would have detected the solana/web3.js protestware patch that exfiltrated private keys."
tags: [corpus, replay, solana, protestware, drift]
---

In late 2024, a protestware patch in `solana/web3.js` modified wallet derivation logic to exfiltrate private keys for specific address ranges. The change was hidden in a minor version bump and justified as a "performance optimization."

## Attack Recap

- The attacker modified `src/crypto/ed25519.ts` to send derived keys to a remote server under the guise of a telemetry ping.
- The patch was only active for wallets matching a hardcoded prefix, making manual review difficult.
- It passed superficial audit because the diff looked like a refactor.

## How Sentinel Would Catch It

Sentinel's **capability classifier** flags when a package gains new abilities in a patch or minor release. For `solana/web3.js`:

1. The `NETWORK_EGRESS` capability appeared in a file previously marked `CRYPTO_PRIMITIVE` only.
2. The structural hash of `src/crypto/ed25519.ts` showed a significant shape change — new conditional branches and a network call inserted into a pure math function.
3. The drift detector bumped severity to `CRITICAL` because the package is in the `financial-crypto` trust tier (high-download, high-sensitivity).

## Realistic CLI Output

```bash
$ sentinel scan --lockfile pnpm-lock.yaml
[DRIFT] @solana/web3.js@1.91.0 → @solana/web3.js@1.91.1
  Ecosystem:    npm
  Capability drift: +NETWORK_EGRESS in src/crypto/ed25519.ts
  Structural hash:  MISMATCH (ed25519.ts shape changed)
  Trust tier:       financial-crypto
  Safe version:     @solana/web3.js@1.91.0
  Action:           BLOCK recommended — network capability in crypto primitive
```

## One-Line Install

```bash
pnpm add -g @sentinel-ai/cli && sentinel scan --lockfile pnpm-lock.yaml
```

Protestware is still malware. Sentinel treats any unauthorized capability gain as a drift incident — no matter the stated motive.
