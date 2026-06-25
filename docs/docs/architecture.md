---
sidebar_position: 3
---

# Architecture

Sentinel splits along four agent boundaries; each is independently
deployable and tested.

```mermaid
flowchart LR
  Alpha["Agent ALPHA<br/>(Rust/eBPF)"] -- "syscalls (eBPF)" --> Bravo["Agent BRAVO<br/>(Go control plane)"]
  Bravo -- "alerts (REST)" --> Forensics["Forensics<br/>(Python + Claude)"]
  Bravo -- "capability fingerprint" --> AST["AST Engine<br/>(Go)"]
  Forensics --> Bot["Safe-Pin Bot<br/>(Node)"]
```

For the canonical reference diagram and the protocol envelopes, see the
[`README.md`](https://github.com/org-sentinel-ai/sentinel-platform/blob/main/README.md)
architecture section and the proto contract in
[`proto/sentinel/v1/`](https://github.com/org-sentinel-ai/sentinel-platform/tree/main/proto/sentinel/v1).

## Data plane

Telemetry envelopes flow `agent → control-plane → forensics`. The
forensics service returns a `{post_mortem_md, safe_pin_patch,
slack_card}` triple that the control plane persists to JSONB columns on
the `alerts` table. The Slack notifier (Go) consumes the `slack_card`
column directly, with a one-line fallback when the column is null.

## Hybrid AI

- **Tier-1 (deferred)** A local SLM running on the user's box for
  triage. Reduces Tier-2 spend by routing only "interesting" alerts.
- **Tier-2** Claude Sonnet 4.6 via the Anthropic API. The prompt is
  cached with `cache_control: ephemeral` so subsequent calls within
  the 5-minute window pay only for the dynamic body. Cost is tracked
  per tenant; default cap is `$50/day`.

## Anonymization

The forensics service anonymises every envelope before calling the
Tier-2 LLM:

- IPs collapse to RFC1918 CIDR (`10.0.0.0/8`, etc.) or to the special
  token `IMDS` for `169.254.169.254`. Public IPs are HMAC'd per `/24`.
- Package names become `pypi:pkg_<hex16>` or `npm:pkg_<hex16>` (HMAC-
  SHA256 with a per-tenant key).
- Pod / service names become deterministic UUID v5 in a fixed
  namespace.
- Env-var *values* are stripped; keys are preserved.
