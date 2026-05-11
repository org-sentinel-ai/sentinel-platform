#!/usr/bin/env bash
# Sentinel — idempotent installer.
#
# Detects whether the current kubectl context points at kind /
# minikube / a real cluster, installs the Sentinel Helm chart from the
# latest tagged release, polls until the control plane reports its
# first detection, and prints a URL into the dashboard.
#
# Re-running this script is safe: every step is idempotent.

set -euo pipefail

SENTINEL_NS="${SENTINEL_NS:-sentinel}"
SENTINEL_RELEASE="${SENTINEL_RELEASE:-sentinel}"
SENTINEL_CHART="${SENTINEL _CHART:-sentinel/sentinel}"
SENTINEL_TAG="${SENTINEL_TAG:-latest}"
DRY_RUN=0

usage() {
    cat <<'USAGE'
Usage: install.sh [--dry-run] [--ns NS] [--release NAME] [--tag TAG]

Options:
  --dry-run        Print what would happen, but do nothing.
  --ns NS          Kubernetes namespace (default: sentinel).
  --release NAME   Helm release name (default: sentinel).
  --tag TAG        Image tag override (default: latest).
USAGE
}

while [ $# -gt 0 ]; do
    case "$1" in
        --dry-run) DRY_RUN=1 ;;
        --ns) SENTINEL_NS="$2"; shift ;;
        --release) SENTINEL_RELEASE="$2"; shift ;;
        --tag) SENTINEL_TAG="$2"; shift ;;
        -h|--help) usage; exit 0 ;;
        *) echo "unknown flag: $1" >&2; usage; exit 2 ;;
    esac
    shift
done

log() { printf '\033[1;36m[sentinel]\033[0m %s\n' "$*"; }
die() { printf '\033[1;31m[sentinel]\033[0m %s\n' "$*" >&2; exit 1; }
run() {
    if [ "$DRY_RUN" -eq 1 ]; then
        printf '\033[1;33m[dry-run]\033[0m %s\n' "$*"
    else
        eval "$@"
    fi
}

require() {
    command -v "$1" >/dev/null 2>&1 || die "missing dependency: $1"
}
# In dry-run we skip the dependency check so the script can be exercised
# in CI sandboxes that have neither helm nor kubectl installed.
if [ "$DRY_RUN" -eq 0 ]; then
    require kubectl
    require helm
fi

# ---------------------------------------------------------------------------
# Detect cluster type so we can suggest a sensible image-pull strategy.
# ---------------------------------------------------------------------------
CONTEXT="$(kubectl config current-context 2>/dev/null || true)"
if [ -z "$CONTEXT" ]; then
    if [ "$DRY_RUN" -eq 1 ]; then
        CONTEXT="(none-dry-run)"
    else
        die "no current kubectl context"
    fi
fi

CLUSTER_TYPE="unknown"
case "$CONTEXT" in
    kind-*)       CLUSTER_TYPE="kind" ;;
    minikube*)    CLUSTER_TYPE="minikube" ;;
    k3d-*)        CLUSTER_TYPE="k3d" ;;
    docker-desktop|docker-for-desktop) CLUSTER_TYPE="docker-desktop" ;;
    *)            CLUSTER_TYPE="external" ;;
esac
log "detected cluster type: $CLUSTER_TYPE (context=$CONTEXT)"

# ---------------------------------------------------------------------------
# Add the Sentinel chart repo if needed and install / upgrade.
# ---------------------------------------------------------------------------
if ! helm repo list -o json 2>/dev/null | grep -q '"name":"sentinel"'; then
    run helm repo add sentinel https://sentinel-ai.github.io/sentinel
fi
run helm repo update sentinel

run kubectl get ns "$SENTINEL_NS" >/dev/null 2>&1 \
    || run kubectl create namespace "$SENTINEL_NS"

run helm upgrade --install "$SENTINEL_RELEASE" "$SENTINEL_CHART" \
    --namespace "$SENTINEL_NS" \
    --set agent.image.tag="$SENTINEL_TAG" \
    --set controlPlane.image.tag="$SENTINEL_TAG"

if [ "$DRY_RUN" -eq 1 ]; then
    log "dry-run complete; no changes made"
    exit 0
fi

# ---------------------------------------------------------------------------
# Wait for control plane + at least one agent pod.
# ---------------------------------------------------------------------------
log "waiting for control plane to become ready..."
kubectl -n "$SENTINEL_NS" rollout status deploy/sentinel-control-plane --timeout=180s

log "waiting for agent DaemonSet to schedule..."
kubectl -n "$SENTINEL_NS" rollout status ds/sentinel-agent --timeout=180s

# ---------------------------------------------------------------------------
# Poll the control plane until the first detection lands.
# ---------------------------------------------------------------------------
PORT=8080
log "port-forwarding control plane on :${PORT}..."
kubectl -n "$SENTINEL_NS" port-forward svc/sentinel-control-plane "${PORT}:8080" >/tmp/sentinel-pf.log 2>&1 &
PF_PID=$!
trap 'kill $PF_PID 2>/dev/null || true' EXIT

sleep 2
deadline=$(( $(date +%s) + 120 ))
while [ "$(date +%s)" -lt "$deadline" ]; do
    if curl -fsS "http://127.0.0.1:${PORT}/health" >/dev/null 2>&1; then
        log "control plane healthy"
        break
    fi
    sleep 2
done

log "polling for first detection..."
while [ "$(date +%s)" -lt "$deadline" ]; do
    count="$(curl -fsS "http://127.0.0.1:${PORT}/api/v1/alerts" \
              | python3 -c 'import json,sys; print(len(json.load(sys.stdin).get("alerts",[])))' \
              2>/dev/null || echo 0)"
    if [ "$count" -gt 0 ] 2>/dev/null; then
        log "first detection observed (alerts=$count)"
        break
    fi
    sleep 5
done

URL="http://127.0.0.1:${PORT}/api/v1/alerts"
log ""
log "  Sentinel is up."
log "  Dashboard (after kubectl port-forward svc/sentinel-dashboard 3000:3000):"
log "    http://127.0.0.1:3000"
log "  Alerts API:"
log "    $URL"
log ""
