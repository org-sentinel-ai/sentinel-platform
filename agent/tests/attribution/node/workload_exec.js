// Synthetic Node.js attribution workload: process spawn (execve).
//
// This workload makes ONE known syscall — an execve(2) (agent PROCESS_SPAWN
// path) — issued from the installed `cross-spawn` npm package, which wraps
// Node's built-in child_process.spawn().  The agent reads the V8
// `--perf-basic-prof` JIT map for this pid, looks the faulting instruction
// pointer up in the interval tree, and
// `nodejs::extract_node_modules_package()` pulls `cross-spawn` out of the
// `node_modules/cross-spawn/...` source path embedded in the V8 symbol.
//
// MUST be run with `node --perf-basic-prof workload_exec.js` so V8 writes
// /tmp/perf-<pid>.map; the CI launcher does this (see README).
//
// The spawned command is `/bin/true` so the workload is hermetic and
// side-effect free.
const crossSpawn = require("cross-spawn");

const child = crossSpawn("/bin/true", []);
child.on("error", () => {
  // The spawn itself may error on non-Linux / constrained CI
  // environments; the execve() syscall has already been emitted
  // and attributed to cross-spawn.
});
