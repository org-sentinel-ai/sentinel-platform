# credential-exfil to S3 — corpus reproduction

## Threat model

A package reads `~/.aws/credentials` and POSTs the contents to an
attacker-controlled S3 bucket. Real-world examples: the `cors-parser`
family of typosquats, 2022.

This reproduction:

- `exfil.py` reads a *synthetic* credentials file from a tempdir
  (we never touch real `~/.aws/credentials`).
- POSTs to `http://192.0.2.20:9999/upload` (RFC 5737 documentation IP).
- Prints what was scanned so the demo is observable.

## Which Sentinel detector fires?

- Agent ALPHA: `openat(~/.aws/credentials)` or `~/.config/gh/hosts.yml`
  on a process previously baselined with no FS-read of `$HOME`.
- Agent ALPHA: `tcp_connect` to a non-allowlisted destination.
- AST engine: `FILE_WRITE` is absent but `NETWORK_EGRESS` + cred-path
  read pattern are present.
- Forensics: classifies blast radius (single secret family) and emits
  rotation instructions in the post-mortem.

## Run

```bash
make trigger-credential-exfil
```

## Safe-to-distribute notes

The credentials are synthesized at runtime in a tempdir; no real
filesystem path is touched. The egress destination is in TEST-NET-1.
The synthetic creds are obviously fake (`AKIAIOSFODNN7EXAMPLE`, the
AWS-published "example access key id").
