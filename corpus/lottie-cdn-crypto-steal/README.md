# lottie-player-style CDN crypto-steal — corpus reproduction

## Threat model

Compromised CDN serves a tampered version of an npm package's
client-side bundle. The tampered bundle wakes up in browsers visiting
the consuming dApp and prompts the user to "connect wallet" — when they
do, it signs a transaction that drains funds to attacker addresses.
Real-world example: `@lottiefiles/lottie-player`, October 2024.

This reproduction simulates the *call-graph fingerprint* of the attack:

- `package.json` declares a clean upstream.
- `dist/bundle.js` is the "served-from-CDN" version, modified to make
  a single HTTP POST to `127.0.0.1:9999` with a body containing the
  string `"connectWallet"`.
- The same script also `eval`s a constant payload (a no-op
  `console.log`) to show the DYNAMIC_EVAL capability surface.

## Which Sentinel detector fires?

- AST engine: capability drift -- the production bundle has
  `NETWORK_EGRESS` + `DYNAMIC_EVAL` that the source manifest did not
  declare.
- Agent ALPHA captures the `connect()` to `127.0.0.1:9999`.
- Forensics emits a post-mortem; safe-pin bot proposes pinning to the
  immediately-prior release.

## Run

```bash
make trigger-lottie-cdn
```

## Safe-to-distribute notes

The "wallet drain" target is `127.0.0.1:9999`. The `eval`-ed payload
is a string literal that resolves to `console.log("benign")`.
