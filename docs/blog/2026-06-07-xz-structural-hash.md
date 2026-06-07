---
title: "Corpus Replay: xz Backdoor Structural-Hash Detection"
description: "How Sentinel would have caught the xz-utils backdoor before it reached production."
tags: [corpus, replay, xz, structural-hash]
---

On 29 March 2024, Andres Freund discovered a sophisticated backdoor in `xz-utils` (liblzma) that had been staged over multiple releases by a persistent actor. The payload was hidden inside obfuscated test files and build macros, ultimately compromising SSH authentication on affected systems.

## Attack Recap

The backdoor was delivered through:
- `build-to-host.m4` — a malicious M4 macro injected into the build system.
- Bad-ELF test files — binary blobs disguised as test data that contained the actual payload.
- Gradual trust erosion — the attacker spent months gaining maintainer trust before inserting the payload.

By the time the backdoor was discovered, it had been shipped in `xz-utils` 5.6.0 and 5.6.1, and had made its way into major Linux distributions.

## How Sentinel Would Catch It

Sentinel's **structural hash** (`internal/sir/hash.go`) computes a Merkle-like hash over the normalized AST shape of a package. Because the published tarball diverged from the GitHub source tag — the backdoor was not present in the public repository — Sentinel would flag a **structural hash mismatch** the moment the lockfile resolved to the compromised version.

Additionally, the backdoor introduced new binary artifacts (`liblzma` linking behavior) that the AST engine's capability classifier would surface as unexpected `PROCESS_SPAWN` and `NETWORK_EGRESS` signals in a package previously classified as pure `COMPRESSION`.

## Realistic CLI Output

```bash
$ sentinel scan --manifest Cargo.toml
[DRIFT] lzma-sys@0.2.3 → lzma-sys@0.2.4
  Source:       crates.io
  Structural hash: MISMATCH (confidence: 0.99)
  New capabilities: PROCESS_SPAWN, NETWORK_EGRESS
  Expected:     COMPRESSION only
  Safe version: lzma-sys@0.2.3
  Action:       BLOCK recommended — hash mismatch in build artifacts
```

## One-Line Install

```bash
curl -fsSL https://sentinel.dev/install.sh | sh && sentinel scan --manifest Cargo.toml
```

Structural hashing turns "trust but verify" into "verify before trust."
