---
sidebar_position: 1
---

# Sentinel

Sentinel is a runtime supply-chain security platform for cloud
workloads. It combines:

- **eBPF + uprobe telemetry** (Agent ALPHA) for low-overhead syscall
  + Python/Node frame capture.
- **A streaming control plane** (Agent BRAVO) that maintains a
  capability fingerprint per `(package, version)` and emits alerts on
  drift.
- **Hybrid AI** (Agent DELTA): a local SLM for triage and a Tier-2
  Claude path for blameless post-mortems + auto-remediation.
- **Safe-Pin Bot** that opens a GitHub PR pinning the offending
  package to a known-safe version.

Browse the sidebar for installation, configuration, threat model, and
the policy DSL reference.
