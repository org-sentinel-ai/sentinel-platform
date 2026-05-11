#!/usr/bin/env bash
set -euo pipefail

CLUSTER_NAME="${CLUSTER_NAME:-sentinel}"
KIND_IMAGE="${KIND_IMAGE:-kindest/node:v1.31.0}"

echo "==> Creating kind cluster '${CLUSTER_NAME}'..."
kind create cluster --name "${CLUSTER_NAME}" --image "${KIND_IMAGE}" --wait 120s || true

echo "==> Loading local images into kind..."
# These will be built by CI / local docker before this script runs
for image in sentinel/control-plane sentinel/dashboard sentinel/agent; do
  if docker inspect "$image:latest" &>/dev/null; then
    kind load docker-image "$image:latest" --name "${CLUSTER_NAME}"
  fi
done

echo "==> Creating sentinel namespace..."
kubectl create namespace sentinel --dry-run=client -o yaml | kubectl apply -f -

echo "==> Cluster ready. Install with: make helm-install"
