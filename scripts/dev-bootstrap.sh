#!/usr/bin/env bash
# Bring up a complete Sentinel dev environment on a local kind cluster.
#
# Steps:
#   1. Ensure kind / docker / helm / kubectl are present.
#   2. Create the "sentinel" kind cluster if it does not exist.
#   3. Build every Sentinel image and load it into the kind cluster.
#   4. Install the Helm chart with the locally-built tags.
#   5. Port-forward the dashboard on http://localhost:3000.

set -euo pipefail

CLUSTER_NAME="${CLUSTER_NAME:-sentinel}"
NAMESPACE="${NAMESPACE:-sentinel}"
TAG="dev"

log() { printf '\033[1;36m[dev]\033[0m %s\n' "$*"; }
die() { printf '\033[1;31m[dev]\033[0m %s\n' "$*" >&2; exit 1; }

for tool in docker kind kubectl helm; do
    command -v "$tool" >/dev/null 2>&1 || die "missing dependency: $tool"
done

# 1. Cluster
if ! kind get clusters | grep -qx "$CLUSTER_NAME"; then
    log "creating kind cluster '$CLUSTER_NAME'..."
    kind create cluster --name "$CLUSTER_NAME"
else
    log "kind cluster '$CLUSTER_NAME' already exists"
fi
kubectl config use-context "kind-$CLUSTER_NAME"

# 2. Build + load images.  We build whatever directories actually ship
# a Dockerfile so the script keeps working as new services are added.
SERVICES=(agent control-plane dashboard ast-engine safe-pin-bot forensics)
for svc in "${SERVICES[@]}"; do
    if [ -f "$svc/Dockerfile" ]; then
        log "building image sentinel/$svc:$TAG..."
        docker build -t "sentinel/$svc:$TAG" -f "$svc/Dockerfile" "$svc"
        log "loading sentinel/$svc:$TAG into kind..."
        kind load docker-image "sentinel/$svc:$TAG" --name "$CLUSTER_NAME"
    elif [ -f "$svc/cmd/server/Dockerfile" ]; then
        # Some services (control-plane) host their Dockerfile under cmd/.
        log "building image sentinel/$svc:$TAG..."
        docker build -t "sentinel/$svc:$TAG" -f "$svc/cmd/server/Dockerfile" .
        log "loading sentinel/$svc:$TAG into kind..."
        kind load docker-image "sentinel/$svc:$TAG" --name "$CLUSTER_NAME"
    fi
done

# 3. Helm install
log "installing Sentinel chart..."
kubectl get ns "$NAMESPACE" >/dev/null 2>&1 || kubectl create namespace "$NAMESPACE"
helm upgrade --install sentinel ./charts/sentinel \
    --namespace "$NAMESPACE" \
    --set controlPlane.image.tag="$TAG" \
    --set agent.image.tag="$TAG"

# 4. Open dashboard
log "waiting for the dashboard rollout..."
kubectl -n "$NAMESPACE" rollout status deploy/sentinel-dashboard --timeout=180s || true

log ""
log "  dev bootstrap complete."
log "  kubectl -n $NAMESPACE port-forward svc/sentinel-dashboard 3000:3000  # then http://localhost:3000"
log ""
