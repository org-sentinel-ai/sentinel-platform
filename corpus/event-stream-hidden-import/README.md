# event-stream-style hidden import — corpus reproduction

## Threat model

A benign-looking NPM package transitively imports a malicious module
that only activates on a specific host fingerprint (e.g. a build-server
hostname, or presence of a wallet file). Once active it fetches a
payload from an attacker URL and executes it. Real-world example:
the `event-stream` / `flatmap-stream` attack, November 2018.

This reproduction simulates the *shape* of the attack:

- `pkg/sneaky.js` exports a function that does an HTTP GET only when
  `process.env.SNEAKY_TRIGGER === "1"`.
- The egress destination is `127.0.0.1:9999` (NOT a real attacker URL).
- The fetched bytes are interpreted as a string and never `eval`-ed.

## Which Sentinel detector fires?

- Agent ALPHA captures the unexpected `connect()` to `127.0.0.1:9999`.
- AST engine (this agent) flags the package's `NETWORK_EGRESS`
  capability — drift versus the previously-recorded baseline.
- Forensics emits a Sonnet-generated post-mortem; safe-pin bot
  proposes the previous-minor release.

## Run

```bash
make trigger-event-stream
```

## Safe-to-distribute notes

The destination is `127.0.0.1:9999` and the fetched response is
discarded. The trigger env var must be set explicitly; the package
behaves as a no-op otherwise.
