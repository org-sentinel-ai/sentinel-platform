#!/usr/bin/env bash
#
# run.sh — Polyglot package-attribution accuracy benchmark (SEN-45).
#
# This is the CI entrypoint.  It must run on a REAL Linux kernel (see
# README.md "What runs where"): it launches each synthetic workload under
# the Sentinel agent, captures the attributions the agent emits as
# newline-delimited JSON (`<runtime>/<name>.observed.json`), then scores
# them against the YAML ground truth with the Go runner and enforces the
# >=95% per-runtime gate.
#
# Locally on a non-Linux dev host the agent cannot load eBPF, so steps 1-2
# (build/run workloads under the agent) are skipped and only the SCORING
# step runs — against any committed `*.observed.json` fixtures.  The
# runner reports runtimes with no observations as SKIP unless
# --require-observed is passed.
#
# Usage:
#   ./run.sh            # local: score whatever observed fixtures exist
#   ./run.sh --ci       # CI: build+run workloads under the agent, then
#                       #     score with --require-observed (hard gate)
#
# Deterministic: workloads, pinned dependency versions, pinned native
# build-ids, and the fixed match key make the score reproducible.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
GATE="${ATTRBENCH_GATE:-0.95}"
MODE="local"
if [[ "${1:-}" == "--ci" ]]; then
  MODE="ci"
fi

echo "==> attrbench: mode=${MODE} gate=${GATE}"

if [[ "${MODE}" == "ci" ]]; then
  # ---------------------------------------------------------------------
  # CI ONLY — requires Linux 6.6, CAP_BPF/CAP_PERFMON/CAP_SYS_PTRACE, a
  # built `sentinel-agent` binary, and the per-runtime toolchains.  The
  # individual build/run/capture steps live in capture.sh, which is
  # invoked once per runtime so a single runtime failing does not abort
  # the others' capture (the gate decides pass/fail, not capture).
  # ---------------------------------------------------------------------
  if [[ "$(uname -s)" != "Linux" ]]; then
    echo "ERROR: --ci requires a Linux kernel; got $(uname -s)" >&2
    exit 3
  fi

  # -----------------------------------------------------------------------
  # Start the agent in observe-only (shadow) mode with the attribution sink
  # enabled. The agent appends every resolved attribution tuple to ${SINK}
  # as NDJSON (the SENTINEL_ATTRBENCH_NDJSON tap in src/telemetry.rs);
  # capture.sh truncates ${SINK} before each workload and copies it to
  # <runtime>/<workload>.observed.json afterwards. SINK and the agent's
  # SENTINEL_ATTRBENCH_NDJSON must be the same path.
  # -----------------------------------------------------------------------
  SINK="${ATTRBENCH_SINK:-/var/run/sentinel/attrbench.ndjson}"
  export ATTRBENCH_SINK="${SINK}"
  mkdir -p "$(dirname "${SINK}")"
  : > "${SINK}"

  AGENT_BIN="${SENTINEL_AGENT_BIN:-${HERE}/../../target/release/sentinel-agent}"
  if [[ ! -x "${AGENT_BIN}" ]]; then
    echo "ERROR: sentinel-agent not found/executable at ${AGENT_BIN}." >&2
    echo "       Build it first: (cd agent && cargo build --release) and/or set SENTINEL_AGENT_BIN." >&2
    exit 4
  fi

  echo "==> starting agent (shadow mode, attrbench sink=${SINK})"
  # Debug logging so the uploaded agent.log is diagnostic (per-event stack frame
  # counts, resolver decisions) when a runtime row is 0%.
  SENTINEL_ATTRBENCH_NDJSON="${SINK}" \
  SENTINEL_ENFORCEMENT_MODE="shadow" \
  SENTINEL_LOG_LEVEL="${ATTRBENCH_AGENT_LOG:-debug}" \
    "${AGENT_BIN}" --node-name attrbench --cluster-name attrbench \
    >"${HERE}/agent.log" 2>&1 &
  AGENT_PID=$!
  # Always stop the agent on exit, even if a capture fails.
  trap 'kill "${AGENT_PID}" 2>/dev/null || true; wait "${AGENT_PID}" 2>/dev/null || true' EXIT
  # Give the periodic uprobe-attach loops a beat to discover the workloads.
  sleep "${ATTRBENCH_AGENT_WARMUP:-3}"
  if ! kill -0 "${AGENT_PID}" 2>/dev/null; then
    echo "ERROR: agent exited during startup; see ${HERE}/agent.log" >&2
    exit 5
  fi

  for rt in python node go jvm native; do
    echo "==> capturing ${rt} attributions under the agent..."
    "${HERE}/capture.sh" "${rt}" || echo "WARN: capture for ${rt} produced no/partial output"
  done
fi

# ---------------------------------------------------------------------
# SCORING — runs everywhere (Go is buildable on the dev host).
# ---------------------------------------------------------------------
echo "==> scoring attributions against ground truth..."
RUNNER_ARGS=(--root "${HERE}" --gate "${GATE}")
if [[ "${MODE}" == "ci" ]]; then
  RUNNER_ARGS+=(--require-observed)
fi

( cd "${HERE}/runner" && go run . "${RUNNER_ARGS[@]}" )
