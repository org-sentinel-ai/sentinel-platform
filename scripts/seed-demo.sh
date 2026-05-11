#!/usr/bin/env bash
# Seed a running Sentinel dev stack with the corpus demo:
#   1. Verify the docker-compose stack is healthy.
#   2. Trigger an IMDS SSRF against victim-python.
#   3. Poll the control plane for the resulting alert.
#   4. Print a URL into the dashboard for that alert.

set -euo pipefail

API="${SENTINEL_API:-http://localhost:8080}"
DASH="${SENTINEL_DASHBOARD:-http://localhost:3000}"
VICTIM="${SENTINEL_VICTIM_PYTHON:-http://localhost:8001}"

log() { printf '\033[1;36m[seed]\033[0m %s\n' "$*"; }
die() { printf '\033[1;31m[seed]\033[0m %s\n' "$*" >&2; exit 1; }

for tool in curl python3; do
    command -v "$tool" >/dev/null 2>&1 || die "missing dependency: $tool"
done

# 1. Sanity check stack.
curl -fsS "$API/health" >/dev/null \
    || die "control plane not reachable at $API; run 'make dev-up' first"
curl -fsS "$VICTIM/health" >/dev/null \
    || die "victim-python not reachable at $VICTIM"

# 2. Trigger SSRF.
log "triggering IMDS SSRF via $VICTIM/trigger-ssrf..."
curl -fsS -X POST "$VICTIM/trigger-ssrf" | sed -e 's/^/   /' || true

# 3. Poll for an alert (up to 30s).
log "polling for the resulting alert..."
ALERT_ID=""
for _ in $(seq 1 30); do
    BODY="$(curl -fsS "$API/api/v1/alerts" 2>/dev/null || true)"
    ALERT_ID="$(printf '%s' "$BODY" \
        | python3 -c 'import json,sys; d=json.load(sys.stdin); ids=[a.get("alert_id") for a in d.get("alerts",[])]; print(ids[-1] if ids else "")' \
        2>/dev/null || true)"
    if [ -n "$ALERT_ID" ]; then
        break
    fi
    sleep 1
done

if [ -z "$ALERT_ID" ]; then
    die "no alert observed within 30s"
fi

log ""
log "  alert_id = $ALERT_ID"
log "  dashboard URL:"
log "    $DASH/alerts/$ALERT_ID"
log ""
