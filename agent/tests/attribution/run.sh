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
