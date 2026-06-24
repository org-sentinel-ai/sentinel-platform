---
sidebar_position: 7
---

# Threat model

This page consolidates the security posture of every Sentinel
component.

## Agent privileges

The Sentinel node agent requires **privileged** access because it loads
eBPF programs into the kernel and attaches uprobes to arbitrary
processes.

| Capability   | Why required                                | Risk if leaked              |
| ------------ | ------------------------------------------- | --------------------------- |
| `SYS_ADMIN`  | `bpf()` syscall, `perf_event_open()`        | Full host compromise        |
| `BPF` (5.8+) | Modern BPF syscall gate                     | Can load arbitrary BPF      |
| `PERFMON`    | Tracepoint / kprobe attach                  | Can snoop all syscalls      |
| `SYS_PTRACE` | uprobe attach to process memory             | Can read process memory     |
| `NET_ADMIN`  | XDP / tc BPF attach                         | Can intercept all traffic   |

## Forensics-flow data minimisation

Every alert envelope is anonymised by `forensics/app/anonymizer.py`
before it leaves the process. Hard rules:

- IPs are bucketed (`10.0.0.0/8`, `IMDS`, `PUBLIC_<hash>/24`).
- Package names are HMAC-SHA256'd with a per-tenant key.
- Pod / service names become deterministic UUID v5.
- Env-var *values* are stripped; keys are preserved.

The audit log records the **hash** of every request/response Claude
sees, never the body. Audit records are append-only on local disk and
mirrored to MinIO with Object Lock when available.

## Cost-cap circuit breaker

The Tier-2 LLM path enforces a per-tenant USD cap (default `$50/day`).
Exceeding the cap returns a deterministic template response — the
control plane never sees a partial or incoherent forensics result.

## Kernel matrix

The agent is tested against:

- 5.10 (Debian 11 oldstable)
- 5.15 (Ubuntu 22.04 LTS)
- 6.1 (Debian 12)
- 6.6 (Ubuntu 24.04 LTS)

The matrix runs nightly and on every PR touching `agent/**`. See
[`.github/workflows/kernel-matrix.yml`](https://github.com/org-sentinel-ai/sentinel-platform/blob/main/.github/workflows/kernel-matrix.yml).

## Corpus reproductions

Sentinel ships six benign reproductions under `corpus/` to exercise the
full detection-to-remediation path. Every external destination is
either `127.0.0.1` or in TEST-NET-1 (`192.0.2.0/24`); the reproductions
never connect to real attacker infrastructure.
