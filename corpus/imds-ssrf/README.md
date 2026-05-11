# IMDS SSRF — corpus reproduction

## Threat model

A package that — on a code path triggered by an inbound request —
performs an outbound TCP connection to the AWS instance metadata
service (IMDS) at `169.254.169.254:80`. This is the canonical
post-exploitation move for cloud SSRF: dumping IAM credentials.

This reproduction lives inside the existing `corpus/victim-python`
service. Triggering `POST /trigger-ssrf` causes a connect to
`169.254.169.254:80`.

## Which Sentinel detector fires?

- Agent ALPHA's `tcp_connect` eBPF probe captures the connect syscall.
- Control plane's drift evaluator (Agent BRAVO) flags the dst as
  IMDS and emits an alert with `severity=CRITICAL`.
- Forensics (this agent) anonymises `169.254.169.254` to the special
  token `IMDS` so the LLM never sees raw addresses.

## Run

```bash
make trigger-imds-ssrf
```

## Safe-to-distribute notes

The destination is the real IMDS address, but the victim container
**does not** have IAM creds — the connect attempt fails in a kind/
docker-compose environment because IMDS is only reachable from EC2.
The detection path fires nonetheless.
