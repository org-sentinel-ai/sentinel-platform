---
sidebar_position: 4
---

# Installation

## One-shot install (kind or real cluster)

```bash
curl -fsSL https://raw.githubusercontent.com/org-sentinel-ai/sentinel-platform/main/scripts/install.sh \
  | bash
```

The script detects whether you are pointed at kind/minikube/a real
cluster, installs the Sentinel Helm chart from the latest tagged
release, polls until the first detection appears, then prints a URL
into the dashboard.

Re-running is safe: the script is idempotent.

## Helm chart (manual)

```bash
helm repo add sentinel https://org-sentinel-ai.github.io/sentinel-platform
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

## Stripe billing setup (SaaS control plane)

1. Create a Stripe account and obtain your **Secret key** and **Webhook signing secret**.
2. Set environment variables in the `saas-control-plane` deployment:
   ```bash
   STRIPE_SECRET_KEY=sk_test_...
   STRIPE_WEBHOOK_SECRET=whsec_...
   STRIPE_PRICE_EDGE=price_...
   STRIPE_PRICE_PLATFORM=price_...
   ```
3. Restart the control plane:
   ```bash
   kubectl rollout restart deployment/sentinel-saas-control-plane -n sentinel
   ```
4. The dashboard billing page (`/billing`) will show plan cards. When Stripe keys are present, the **Subscribe** button creates a real Stripe Customer + Subscription.

## COSign key generation and model signing

Sentinel agents verify Tier-1 SLM artifacts with [cosign](https://docs.sigstore.dev/cosign/overview/) before loading.

### 1. Generate a key pair

```bash
cosign generate-key-pair
# Produces: cosign.key (private) and cosign.pub (public)
```

### 2. Sign a model artifact

```bash
export COSIGN_PRIVATE_KEY=cosign.key
./scripts/cosign-sign.sh model.onnx ghcr.io/sentinel-ai/models/tier1:latest
```

This produces:
- `model.onnx.sig` — detached signature
- `model.onnx.cert` — signing certificate
- Pushed OCI artifact with attached signature

### 3. Verify before loading (agent side)

The agent reads `COSIGN_PUB_KEY` from the environment. If set, it runs:

```bash
cosign verify-blob --key cosign.pub --signature model.onnx.sig model.onnx
```

If the key is **not** set, verification is skipped with a warning so dev clusters still start.

## Air-gapped installation (Sovereign tier)

For environments with no external network access:

```bash
helm install sentinel charts/sentinel \
  --namespace sentinel --create-namespace \
  -f charts/sentinel/values-airgapped.yaml
```

### What the air-gapped values change

| Setting | Effect |
|---|---|
| `SENTINEL_SAAS_URL=""` | Disables callbacks to the SaaS control plane. |
| `FORENSICS_URL=""` | Disables Tier-2 Claude forensics (no API key needed). |
| `SLM_URL` | Points to an **in-cluster** SLM inference service. |
| `imagePullSecrets` | Authenticates to a private container registry. |
| `extraVolumes` | Mounts cosign public key + pre-loaded model artifacts from ConfigMap/Secret. |

### Pre-requisites

1. Push all Sentinel images (`agent`, `control-plane`, `dashboard`, `postgres`, `minio`) to your private registry.
2. Create the registry pull secret:
   ```bash
   kubectl create secret docker-registry sentinel-registry-secret \
     --docker-server=registry.internal \
     --docker-username=robot \
     --docker-password=... \
     -n sentinel
   ```
3. Create the cosign public-key secret:
   ```bash
   kubectl create secret generic sentinel-cosign-pub \
     --from-file=cosign.pub=./cosign.pub \
     -n sentinel
   ```
4. (Optional) Pre-load model artifacts into a ConfigMap or PVC:
   ```bash
   kubectl create configmap sentinel-models \
     --from-file=model.onnx=./model.onnx \
     --from-file=model.onnx.sig=./model.onnx.sig \
     -n sentinel
   ```

The agent will verify signatures using the mounted key and load models from `/var/lib/sentinel/models`. No outbound calls are made.
