---
sidebar_position: 2
---

# Quickstart

Sentinel ships a dev stack that runs end-to-end on Docker Compose.

## Prerequisites

- Docker 24+ with Compose v2
- Go 1.23+
- Node 22+ and pnpm 9+
- Python 3.11+ (only required to run the attack corpus reproductions)

## Bring up the stack

```bash
git clone https://github.com/org-sentinel-ai/sentinel-platform.git
cd sentinel
make dev          # docker compose up -d --build
```

Components that come up:

| Service            | Port  | Purpose                          |
| ------------------ | ----- | -------------------------------- |
| `postgres`         | 5432  | Alert / fingerprint store        |
| `control-plane`    | 8080  | REST + gRPC                      |
| `dashboard`        | 3000  | Next.js UI                       |
| `ast-engine`       | 8081  | Capability classifier            |
| `safe-pin-bot`     | 3002  | GitHub-App PR opener             |
| `forensics`        | 8082  | Tier-2 LLM service               |
| `minio`            | 9001  | Audit log storage (Object Lock)  |
| `victim-python`    | 8001  | Demo target for IMDS SSRF        |
| `victim-node`      | 3001  | Demo target for the Node corpus  |

## Fire the canonical demo

```bash
make trigger-imds-ssrf
```

This POSTs to the victim Python service, which connects to AWS IMDS.
The agent observes the `tcp_connect`, the control plane fires an alert,
and the dashboard at [http://localhost:3000](http://localhost:3000) renders the timeline.

## Run the full corpus

```bash
make corpus-all
```

The corpus contains six benign reproductions (IMDS SSRF, hidden import,
xz-style staging, lottie CDN drain, reverse-shell prologue, credential
exfil) using `127.0.0.1` and RFC 5737 documentation IPs as benign sinks.

## Tear down

```bash
make dev-down
```
