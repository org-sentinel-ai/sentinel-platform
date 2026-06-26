# Running the attribution capture locally (without CI)

The scoring half of this harness (`runner/`) runs anywhere. The **capture**
half needs a real Linux kernel with eBPF, which a macOS dev host cannot provide
natively. This doc records how to run a real capture locally and — importantly —
the blockers that currently sit between "harness wired" and "real ≥95% number".

## TL;DR status (2026-06)

| Piece | State |
|---|---|
| Scorer (`runner/`) + ground-truth fixtures (all 5 runtimes) | ✅ done, runs anywhere |
| Attribution sink (`SENTINEL_ATTRBENCH_NDJSON` in `src/telemetry.rs`) | ✅ implemented + unit-tested |
| Capture orchestration (`run.sh --ci` starts the agent) | ✅ wired |
| **Agent compiles on a clean toolchain** | ❌ **blocked** — see "Blocker 1" |
| Agent emits `execve` / `openat` attributions | ❌ not implemented — only `tcp_connect` today (see "Blocker 2") |

So today a local capture can produce numbers for the **network-egress**
(`tcp_connect`) fixtures *once the agent builds*; the `execve`/`openat` fixtures
will read 0% until those probes exist.

## How the capture works

1. `run.sh --ci` starts `sentinel-agent` in shadow (observe-only) mode with
   `SENTINEL_ATTRBENCH_NDJSON=<sink>`. The sink is a debug tap in
   `TelemetryPipeline::submit_event` that appends every resolved attribution
   tuple to `<sink>` as NDJSON, with field names mirroring
   `proto sentinel.v1.Event` so `runner/score.go` decodes it verbatim.
2. For each runtime, `capture.sh` truncates `<sink>`, runs each synthetic
   workload (so the agent's uprobes attribute its syscalls), then copies
   `<sink>` to `<runtime>/<workload>.observed.json`.
3. The Go scorer diffs observed vs. ground truth and enforces the ≥95% gate.

The sink is **off unless `SENTINEL_ATTRBENCH_NDJSON` is set** — it never runs in
production.

## Kernel options on a Mac (all viable; pick by what you're testing)

| Option | Gets you | Notes |
|---|---|---|
| **Docker Desktop** | kprobe/uprobe attribution (the ≥95% number) | Probed: kernel 6.12-linuxkit, **BTF present**. Fixed kernel → no BPF-LSM cmdline. Fastest path. |
| **Apple `container`** | same, **plus** BPF-LSM enforcement | Per-container kernel; default lacks full eBPF tracing — build a custom kernel (`CONFIG_BPF_EVENTS`, `CONFIG_DEBUG_INFO_BTF`, `+pahole`) and `container system kernel set`. Only local way to exercise `lsm=bpf`. |
| **Lima / Colima** | same as Apple `container` | Bring-your-own-kernel VM; add `lsm=bpf` to the cmdline for enforcement tests. |

Run the capture inside any of these (privileged, with `CAP_BPF`/`CAP_PERFMON`/
`CAP_SYS_PTRACE`):

```bash
# in a Linux env with the agent built:
cd agent && cargo build --release
cd tests/attribution && SENTINEL_AGENT_BIN=../../target/release/sentinel-agent ./run.sh --ci
```

## Blocker 1 — the agent does not compile on a clean stable toolchain

A `cargo build --lib` in a clean `rust:1` container fails with 25 errors that
**predate the attribution work**:

- **Dependency drift.** The code uses `aya::Ebpf` (aya **0.13** API) but
  `Cargo.toml` pins `aya = "0.12"` (where the type is `Bpf`). `goblin::Object`
  needs features the manifest disables (`default-features = false` with only the
  `elf*` features). No `Cargo.lock` is committed, so resolution drifts. Fix:
  align `Cargo.toml` (and commit a `Cargo.lock`) to the API the code targets.
- **BPF object must be built first.** `lib.rs` `include_bytes!(...
  bpfel-unknown-none/debug/agent)` requires the `agent-ebpf` crate to be
  compiled to BPF bytecode (needs `bpf-linker`) before the userspace lib links.
- **A few real code errors** (`jvm.rs:292` borrow, `native.rs:295` `regs`,
  `native.rs:513` type mismatch).

Until this is fixed, neither the sink's unit tests nor any capture can run. This
is the single highest-priority unblock for the Bet-1 accuracy number.

## Blocker 2 — only `tcp_connect` is attributed today

The eBPF side hooks `tcp_connect` (kprobe) + `socket_connect` (LSM). There are
no `execve`/`openat` probes, and `process_event` is the only path that calls
`submit_event`. So the `*_exec` (execve) and `*_openat` (openat) ground-truth
fixtures describe attribution that isn't built yet (PROCESS_SPAWN / FILE_WRITE).
They're correct *targets*; closing them is a probe-side feature, tracked
separately from the sink.
