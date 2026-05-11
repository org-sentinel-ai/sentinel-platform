---
sidebar_position: 4
---

# Installation

## One-shot install (kind or real cluster)

```bash
curl -fsSL https://raw.githubusercontent.com/sentinel-ai/sentinel/main/scripts/install.sh \
  | bash
```

The script detects whether you are pointed at kind/minikube/a real
cluster, installs the Sentinel Helm chart from the latest tagged
release, polls until the first detection appears, then prints a URL
into the dashboard.

Re-running is safe: the script is idempotent.

## Helm chart (manual)

```bash
helm repo add sentinel https://sentinel-ai.github.io/sentinel
helm repo update
helm install sentinel sentinel/sentinel \
  --namespace sentinel --create-namespace \
  --set agent.image.tag=v0.1.0 \
  --set controlPlane.image.tag=v0.1.0
```

## Local dev (no cluster)

```bash
make dev          # docker compose stack on your laptop
```

## Required cluster capabilities (production)

The agent loads eBPF programs and attaches uprobes, so the agent pods
need:

- `privileged: true` *or* the more granular set
  `SYS_ADMIN`, `BPF`, `PERFMON`, `SYS_PTRACE`, `NET_ADMIN`.
- `hostPID: true` so `/proc/<pid>` resolves to host PIDs.
- A kernel matching the [supported kernel matrix](./threat-model#kernel-matrix).
