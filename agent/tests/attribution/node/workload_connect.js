// Synthetic Node.js attribution workload: outbound TCP connect.
//
// This workload makes ONE known syscall — a connect(2) (agent
// `tcp_connect` event) — from inside the installed `axios` package.
// The agent reads the V8 `--perf-basic-prof` JIT map for this pid,
// looks the faulting instruction pointer up in the interval tree, and
// `nodejs::extract_node_modules_package()` pulls `axios` out of the
// `node_modules/axios/...` source path embedded in the V8 symbol.
//
// MUST be run with `node --perf-basic-prof workload_connect.js` so V8
// writes /tmp/perf-<pid>.map; the CI launcher does this (see README).
//
// Destination is RFC 5737 TEST-NET-1 so the workload is safe and
// hermetic; the connect attempt firing the kprobe is all we need.
const axios = require("axios");

axios
  .get("http://192.0.2.10/", { timeout: 1 })
  .catch(() => {
    // Connection failure is expected; the connect() syscall has already
    // been emitted and attributed to axios.
  });
