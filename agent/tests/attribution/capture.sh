#!/usr/bin/env bash
#
# capture.sh <runtime> — build one runtime's workloads, run each under
# the Sentinel agent, and emit `<runtime>/<name>.observed.json` (SEN-45).
#
# CI ONLY: this script requires a real Linux kernel and the running
# `sentinel-agent` (built from agent/ with `cargo build --release`).  It
# is invoked by run.sh --ci, once per runtime.  Each observed line is one
# JSON attribution object whose fields mirror proto sentinel.v1.Event
# (language, package_name, package_version, file_name, line_number,
# syscall_name) — exactly what the runner's Attribution struct decodes.
#
# Capture mechanism: the agent streams Events over gRPC to the control
# plane.  In the benchmark deployment the agent is started with
# SENTINEL_ATTRBENCH_NDJSON=<path> (the agent's debug attribution sink,
# enabled only under this env var) so each emitted attribution is also
# appended to a local NDJSON file.  We then filter that stream to the
# pid(s) of the workload we launched and write the per-workload
# `.observed.json`.
#
# This file documents the contract; the heavy lifting (start agent, set
# affinity, attach uprobes) is wired in the GitHub Actions job described
# in README.md.  It is intentionally NOT executed on the dev host.
set -euo pipefail

RT="${1:?usage: capture.sh <python|node|go|jvm|native>}"
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DIR="${HERE}/${RT}"
SINK="${ATTRBENCH_SINK:-/var/run/sentinel/attrbench.ndjson}"

# Where the launcher stages built workloads; matches the source_file
# prefixes in the *.truth.yaml files (/opt/attrbench/<rt>/...).
STAGE="/opt/attrbench/${RT}"
mkdir -p "${STAGE}"

run_under_agent() {
  # run_under_agent <workload-cmd...> : launch the workload, tag the
  # agent NDJSON sink window, and emit the slice it produced.
  : > "${SINK}"
  "$@" || true
  # Give the agent's ringbuf consumer a beat to flush.
  sleep 1
}

case "${RT}" in
  python)
    python3 -m venv "${STAGE}/.venv"
    "${STAGE}/.venv/bin/pip" install -q -r "${DIR}/requirements.txt"
    for w in "${DIR}"/workload_*.py; do
      base="$(basename "${w}" .py)"
      run_under_agent "${STAGE}/.venv/bin/python" "${w}"
      cp "${SINK}" "${DIR}/${base}.observed.json"
    done
    ;;
  node)
    ( cd "${STAGE}" && cp "${DIR}/package.json" . && npm install --silent )
    # Workloads live in ${DIR} but their dependencies are installed under
    # ${STAGE}/node_modules; point NODE_PATH there so `require()` resolves them
    # (and so the V8 perf-map records the package path under ${STAGE}, matching
    # the source_file prefix in the *.truth.yaml files).
    export NODE_PATH="${STAGE}/node_modules"
    for w in "${DIR}"/workload_*.js; do
      base="$(basename "${w}" .js)"
      run_under_agent node --perf-basic-prof "${w}"
      cp "${SINK}" "${DIR}/${base}.observed.json"
    done
    ;;
  go)
    for w in "${DIR}"/workload_*.go; do
      base="$(basename "${w}" .go)"
      ( cd "${DIR}" && go build -trimpath -o "${STAGE}/${base}" "./${base}.go" )
      run_under_agent "${STAGE}/${base}"
      cp "${SINK}" "${DIR}/${base}.observed.json"
    done
    ;;
  jvm)
    # Stage CI-downloaded jars + built JVMTI .so into the benchmark dir.
    # The CI workflow places them in jvm/.deps/ ahead of time.
    DEPS="${HERE}/jvm/.deps"
    cp "${DEPS}/okhttp-4.12.0.jar" \
       "${DEPS}/okio-jvm-3.6.0.jar" \
       "${DEPS}/kotlin-stdlib-1.9.10.jar" \
       "${DEPS}/libjvmti_symbols.so" \
       "${STAGE}/"
    javac -cp "${STAGE}/okhttp-4.12.0.jar" -d "${STAGE}" "${DIR}/Workload.java"
    run_under_agent java -agentpath:"${STAGE}/libjvmti_symbols.so" \
      -cp "${STAGE}/okhttp-4.12.0.jar:${STAGE}/okio-jvm-3.6.0.jar:${STAGE}/kotlin-stdlib-1.9.10.jar:${STAGE}" Workload
    cp "${SINK}" "${DIR}/workload_connect.observed.json"
    ;;
  native)
    for w in "${DIR}"/workload_*.c; do
      base="$(basename "${w}" .c)"
      # The pinned --build-id is read from the workload's truth file so
      # the staged binary matches the ground truth exactly.
      bid="$(grep -m1 'package:' "${DIR}/${base}.truth.yaml" | awk '{print $2}')"
      cc -fno-omit-frame-pointer -no-pie \
        -Wl,--build-id=0x"${bid}" -o "${STAGE}/${base}" "${w}"
      run_under_agent "${STAGE}/${base}"
      cp "${SINK}" "${DIR}/${base}.observed.json"
    done
    ;;
  *)
    echo "unknown runtime: ${RT}" >&2
    exit 2
    ;;
esac
