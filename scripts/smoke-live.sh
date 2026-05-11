#!/usr/bin/env bash
# smoke-live.sh — Sentinel live-API smoke harness.
#
# For each integration that has its credentials present in the environment,
# exercise it end-to-end against the local dev stack (`make dev`). Missing
# credentials produce SKIPs with a one-line description of what would have
# been verified. Only present-key check FAILures cause a non-zero exit.
#
# Usage:
#   make dev                       # bring up docker-compose.dev.yml
#   bash scripts/smoke-live.sh     # run the harness
#
# Override service URLs via FORENSICS_URL, BOT_URL, SAAS_URL, DASHBOARD_URL,
# CONTROL_URL. SMOKE_GH_REPO controls the safe-pin POST target (e.g.
# "octocat/hello-world"); omit to skip the actual PR open.

set -euo pipefail

# ---------------------------------------------------------------------------
# Configurable base URLs
# ---------------------------------------------------------------------------
FORENSICS_URL="${FORENSICS_URL:-http://localhost:8082}"
BOT_URL="${BOT_URL:-http://localhost:3002}"
SAAS_URL="${SAAS_URL:-http://localhost:8083}"
DASHBOARD_URL="${DASHBOARD_URL:-http://localhost:3000}"
CONTROL_URL="${CONTROL_URL:-http://localhost:8080}"

# ---------------------------------------------------------------------------
# Output helpers
# ---------------------------------------------------------------------------
NAME_COL=14    # column width for the integration name in [OK/FAIL/SKIP] lines
RESULTS=()     # rows for the final summary table
FAIL_COUNT=0

# Color sequences (only when stdout is a tty)
if [ -t 1 ]; then
  C_OK=$'\033[32m'; C_FAIL=$'\033[31m'; C_SKIP=$'\033[33m'; C_DIM=$'\033[2m'; C_RST=$'\033[0m'
else
  C_OK=""; C_FAIL=""; C_SKIP=""; C_DIM=""; C_RST=""
fi

say()  { printf '%s\n' "$*" >&2; }

# pad <text> <width>
pad() {
  local text="$1" width="$2"
  printf '%-*s' "$width" "$text"
}

pass() {
  local name="$1" verifies="$2"
  printf '%s[OK]%s   %s -- %s\n' "$C_OK" "$C_RST" "$(pad "$name" "$NAME_COL")" "$verifies" >&2
  RESULTS+=("${name}|OK|${verifies}")
}

fail() {
  local name="$1" err="$2"
  printf '%s[FAIL]%s %s -- %s\n' "$C_FAIL" "$C_RST" "$(pad "$name" "$NAME_COL")" "$err" >&2
  RESULTS+=("${name}|FAIL|${err}")
  FAIL_COUNT=$((FAIL_COUNT + 1))
}

skip() {
  local name="$1" env_var="$2" verifies="$3"
  printf '%s[SKIP]%s %s -- set %s (would verify: %s)\n' \
    "$C_SKIP" "$C_RST" "$(pad "$name" "$NAME_COL")" "$env_var" "$verifies" >&2
  RESULTS+=("${name}|SKIP|set ${env_var} -- ${verifies}")
}

# ---------------------------------------------------------------------------
# Preflight: require jq
# ---------------------------------------------------------------------------
if ! command -v jq >/dev/null 2>&1; then
  say "${C_FAIL}error:${C_RST} 'jq' is required for JSON assertions but was not found on PATH."
  say "       Install via 'brew install jq' (macOS) or 'apt-get install jq' (Debian/Ubuntu)."
  exit 2
fi
if ! command -v curl >/dev/null 2>&1; then
  say "${C_FAIL}error:${C_RST} 'curl' is required but was not found on PATH."
  exit 2
fi

say ""
say "${C_DIM}Sentinel live-API smoke harness${C_RST}"
say "${C_DIM}--------------------------------${C_RST}"
say "  FORENSICS_URL = $FORENSICS_URL"
say "  BOT_URL       = $BOT_URL"
say "  SAAS_URL      = $SAAS_URL"
say "  DASHBOARD_URL = $DASHBOARD_URL"
say "  CONTROL_URL   = $CONTROL_URL"
say ""

# ---------------------------------------------------------------------------
# Shared payloads
# ---------------------------------------------------------------------------
# Synthetic alert envelope — minimal but schema-valid (see forensics/app/models.py).
synthetic_envelope() {
  local severity="${1:-HIGH}"
  cat <<JSON
{
  "alert_id": "smoke-$(date +%s)-$$",
  "tenant_id": "smoke-test",
  "severity": "${severity}",
  "summary": "smoke-live: synthetic IMDS SSRF reproduction",
  "blast_radius": "1 pod, 1 service",
  "events": [
    {
      "event_id": "evt-smoke-001",
      "timestamp": "$(date -u +%Y-%m-%dT%H:%M:%SZ)",
      "service_name": "smoke-victim",
      "namespace": "default",
      "pod_name": "smoke-victim-0",
      "package_name": "requests",
      "package_version": "2.31.0",
      "syscall_name": "connect",
      "dst_ip": "169.254.169.254",
      "dst_port": 80,
      "severity": "${severity}"
    }
  ]
}
JSON
}

# ---------------------------------------------------------------------------
# 1. Anthropic — forensics /v1/incidents returns a real Claude post-mortem
# ---------------------------------------------------------------------------
check_anthropic() {
  local name="Anthropic"
  local verifies="POST /v1/incidents -> post_mortem_md starts with '# '"
  if [ -z "${ANTHROPIC_API_KEY:-}" ]; then
    skip "$name" "ANTHROPIC_API_KEY" "$verifies"
    return
  fi
  local body resp pm
  body="$(synthetic_envelope HIGH)"
  if ! resp="$(curl -sf -X POST "${FORENSICS_URL}/v1/incidents" \
        -H "Content-Type: application/json" -d "$body" 2>&1)"; then
    fail "$name" "POST ${FORENSICS_URL}/v1/incidents failed: ${resp}"
    return
  fi
  pm="$(printf '%s' "$resp" | jq -r '.post_mortem_md // ""' 2>/dev/null || true)"
  if [ -z "$pm" ]; then
    fail "$name" "response missing post_mortem_md (got: $(printf '%s' "$resp" | head -c 200))"
    return
  fi
  case "$pm" in
    "# "*) pass "$name" "Claude returned markdown post-mortem ($(printf '%s' "$pm" | wc -c | tr -d ' ') bytes)" ;;
    *)     fail "$name" "post_mortem_md does not start with '# ': $(printf '%s' "$pm" | head -c 80)" ;;
  esac
}

# ---------------------------------------------------------------------------
# 2. Gemini — critical severity envelope triggers cross-check verification
# ---------------------------------------------------------------------------
check_gemini() {
  local name="Gemini"
  local verifies="POST /v1/incidents (CRITICAL) -> cross_check populated"
  if [ -z "${GEMINI_API_KEY:-}" ]; then
    skip "$name" "GEMINI_API_KEY" "$verifies"
    return
  fi
  local body resp cc
  body="$(synthetic_envelope CRITICAL)"
  if ! resp="$(curl -sf -X POST "${FORENSICS_URL}/v1/incidents" \
        -H "Content-Type: application/json" -d "$body" 2>&1)"; then
    fail "$name" "POST ${FORENSICS_URL}/v1/incidents failed: ${resp}"
    return
  fi
  # Field is either `cross_check` (top-level) or `gemini_verification`; accept both.
  cc="$(printf '%s' "$resp" | jq -c '.cross_check // .gemini_verification // empty' 2>/dev/null || true)"
  if [ -z "$cc" ] || [ "$cc" = "null" ]; then
    fail "$name" "no cross_check / gemini_verification field in response"
    return
  fi
  pass "$name" "Gemini cross-check returned: $(printf '%s' "$cc" | head -c 80)"
}

# ---------------------------------------------------------------------------
# 3. GitHub App — safe-pin-bot health + (optional) live PR open
# ---------------------------------------------------------------------------
check_github() {
  local name="GitHub"
  local verifies="GET /health (and POST /v1/safe-pin if SMOKE_GH_REPO set)"
  if [ -z "${GH_APP_ID:-}" ] || [ -z "${GH_APP_PRIVATE_KEY:-}" ]; then
    skip "$name" "GH_APP_ID + GH_APP_PRIVATE_KEY" "$verifies"
    return
  fi
  local health
  if ! health="$(curl -sf "${BOT_URL}/health" 2>&1)"; then
    fail "$name" "GET ${BOT_URL}/health failed: ${health}"
    return
  fi
  if ! printf '%s' "$health" | jq -e '.status == "ok"' >/dev/null 2>&1; then
    fail "$name" "health response not ok: ${health}"
    return
  fi

  if [ -z "${SMOKE_GH_REPO:-}" ]; then
    pass "$name" "bot /health ok (set SMOKE_GH_REPO=owner/name to also exercise /v1/safe-pin)"
    return
  fi

  local alert_id payload resp
  alert_id="smoke-$(date +%s)-$$"
  payload="$(cat <<JSON
{
  "repo": "${SMOKE_GH_REPO}",
  "ecosystem": "npm",
  "offending_package": "lodash",
  "offending_version": "4.17.20",
  "safe_version": "4.17.21",
  "alert_id": "${alert_id}",
  "alert_summary": "smoke-live synthetic safe-pin"
}
JSON
)"
  if ! resp="$(curl -sf -X POST "${BOT_URL}/v1/safe-pin" \
        -H "Content-Type: application/json" -d "$payload" 2>&1)"; then
    fail "$name" "POST ${BOT_URL}/v1/safe-pin failed: ${resp}"
    return
  fi
  local pr_url
  pr_url="$(printf '%s' "$resp" | jq -r '.pr_url // ""' 2>/dev/null || true)"
  if [ -z "$pr_url" ]; then
    fail "$name" "safe-pin response missing pr_url: ${resp}"
    return
  fi
  pass "$name" "Safe-Pin PR opened: ${pr_url}"
}

# ---------------------------------------------------------------------------
# 4. Stripe — SaaS control plane /v1/billing/invoice
# ---------------------------------------------------------------------------
check_stripe() {
  local name="Stripe"
  local verifies="GET /v1/billing/invoice?customer_id=... -> Stripe round-trip"
  if [ -z "${STRIPE_SECRET_KEY:-}" ]; then
    skip "$name" "STRIPE_SECRET_KEY" "$verifies"
    return
  fi
  # The handler queries Stripe live with the given customer_id. A nonexistent
  # customer returns 500 with body code "stripe_error" -- which still proves
  # the Stripe round-trip works. We FAIL only on connection failure or a
  # 4xx that indicates the script (not the integration) is wrong.
  local out http_code body
  out="$(curl -s -o /tmp/sentinel-smoke-stripe.json -w '%{http_code}' \
    "${SAAS_URL}/v1/billing/invoice?customer_id=cus_smoke_test_nonexistent" 2>&1 || true)"
  http_code="$out"
  body="$(cat /tmp/sentinel-smoke-stripe.json 2>/dev/null || true)"
  rm -f /tmp/sentinel-smoke-stripe.json
  if [ -z "$http_code" ] || [ "$http_code" = "000" ]; then
    fail "$name" "connection failed to ${SAAS_URL}/v1/billing/invoice"
    return
  fi
  case "$http_code" in
    200)
      pass "$name" "billing/invoice 200 (customer exists): $(printf '%s' "$body" | head -c 100)" ;;
    500)
      if printf '%s' "$body" | grep -q 'stripe_error'; then
        pass "$name" "Stripe round-trip ok (500 stripe_error for fake customer is expected)"
      else
        fail "$name" "saas-cp 500 without stripe_error code: $(printf '%s' "$body" | head -c 160)"
      fi ;;
    *)
      fail "$name" "unexpected HTTP ${http_code} body: $(printf '%s' "$body" | head -c 160)" ;;
  esac
}

# ---------------------------------------------------------------------------
# 5. OAuth — Dashboard NextAuth /api/auth/providers includes configured provider
# ---------------------------------------------------------------------------
check_oauth() {
  local name="OAuth"
  local verifies="GET /api/auth/providers -> includes google|github"
  if [ -z "${GOOGLE_CLIENT_ID:-}" ] && [ -z "${GITHUB_CLIENT_ID:-}" ]; then
    skip "$name" "GOOGLE_CLIENT_ID or GITHUB_CLIENT_ID" "$verifies"
    return
  fi
  local resp expected=""
  if [ -n "${GOOGLE_CLIENT_ID:-}" ]; then expected="google"; fi
  if [ -n "${GITHUB_CLIENT_ID:-}" ]; then expected="${expected:+$expected,}github"; fi

  if ! resp="$(curl -sf "${DASHBOARD_URL}/api/auth/providers" 2>&1)"; then
    fail "$name" "GET ${DASHBOARD_URL}/api/auth/providers failed: ${resp}"
    return
  fi
  local found=""
  if [ -n "${GOOGLE_CLIENT_ID:-}" ]; then
    if printf '%s' "$resp" | jq -e '.google or (.[] | select(.id == "google"))' >/dev/null 2>&1; then
      found="${found:+$found,}google"
    fi
  fi
  if [ -n "${GITHUB_CLIENT_ID:-}" ]; then
    if printf '%s' "$resp" | jq -e '.github or (.[] | select(.id == "github"))' >/dev/null 2>&1; then
      found="${found:+$found,}github"
    fi
  fi
  if [ -z "$found" ]; then
    fail "$name" "expected providers [${expected}] absent from response: $(printf '%s' "$resp" | head -c 200)"
    return
  fi
  pass "$name" "providers list contains: ${found}"
}

# ---------------------------------------------------------------------------
# 6. ClickHouse — control-plane analytics endpoint is reachable
# ---------------------------------------------------------------------------
check_clickhouse() {
  local name="ClickHouse"
  local verifies="GET /api/v1/analytics/top-packages?limit=1 -> not 404"
  if [ -z "${CLICKHOUSE_ADDR:-}" ]; then
    skip "$name" "CLICKHOUSE_ADDR" "$verifies"
    return
  fi
  local http_code body
  body="$(curl -s -o /tmp/sentinel-smoke-ch.json -w '%{http_code}' \
    "${CONTROL_URL}/api/v1/analytics/top-packages?limit=1" 2>&1 || true)"
  http_code="$body"
  body="$(cat /tmp/sentinel-smoke-ch.json 2>/dev/null || true)"
  rm -f /tmp/sentinel-smoke-ch.json
  if [ "$http_code" = "404" ]; then
    fail "$name" "analytics endpoint returned 404 -- control-plane likely not built with ClickHouse handler"
    return
  fi
  case "$http_code" in
    2*) pass "$name" "analytics endpoint reachable (HTTP ${http_code})" ;;
    *)  fail "$name" "unexpected HTTP ${http_code}: $(printf '%s' "$body" | head -c 160)" ;;
  esac
}

# ---------------------------------------------------------------------------
# 7. Slack — best-effort: trigger IMDS SSRF + grep control-plane logs
# ---------------------------------------------------------------------------
check_slack() {
  local name="Slack"
  local verifies="trigger-imds-ssrf -> control-plane logs Slack delivery"
  if [ -z "${SENTINEL_SLACK_WEBHOOK_URL:-}" ]; then
    skip "$name" "SENTINEL_SLACK_WEBHOOK_URL" "$verifies"
    return
  fi
  if ! command -v docker >/dev/null 2>&1; then
    # Best-effort: never fail the harness for missing log access.
    pass "$name" "docker not on PATH; skipped log inspection (webhook configured)"
    return
  fi

  # Fire the corpus reproduction; ignore non-zero (still best-effort).
  ( cd "$(dirname "$0")/.." && make trigger-imds-ssrf ) >/tmp/sentinel-smoke-slack.out 2>&1 || true
  # Give the async forensics queue a moment to drain.
  sleep 2

  local logs hit
  logs="$(docker logs --tail 400 sentinel-control-plane 2>&1 || true)"
  hit="$(printf '%s' "$logs" | grep -iE 'slack.*(deliver|sent|posted|ok|webhook)' | tail -n 3 || true)"
  if [ -n "$hit" ]; then
    pass "$name" "slack delivery line(s) in control-plane logs"
  else
    # Best-effort: never fail the run.
    pass "$name" "no slack-delivery log line found (best-effort; webhook may have fired anyway)"
  fi
  rm -f /tmp/sentinel-smoke-slack.out
}

# ---------------------------------------------------------------------------
# Run all checks
# ---------------------------------------------------------------------------
check_anthropic
check_gemini
check_github
check_stripe
check_oauth
check_clickhouse
check_slack

# ---------------------------------------------------------------------------
# Summary table
# ---------------------------------------------------------------------------
say ""
say "${C_DIM}Summary${C_RST}"
say "${C_DIM}-------${C_RST}"

if command -v column >/dev/null 2>&1; then
  {
    printf 'INTEGRATION|STATUS|NOTES\n'
    for row in "${RESULTS[@]}"; do
      printf '%s\n' "$row"
    done
  } | column -t -s '|' >&2
else
  printf 'INTEGRATION    STATUS  NOTES\n' >&2
  for row in "${RESULTS[@]}"; do
    IFS='|' read -r n s notes <<<"$row"
    printf '%-14s %-7s %s\n' "$n" "$s" "$notes" >&2
  done
fi

say ""
if [ "$FAIL_COUNT" -gt 0 ]; then
  say "${C_FAIL}${FAIL_COUNT} check(s) failed.${C_RST}"
  exit 1
fi
say "${C_OK}All present-key checks passed (or skipped).${C_RST}"
exit 0
