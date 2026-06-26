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
| Userspace agent compiles + lib tests | ✅ green (75/75) |
| `agent-ebpf` Rust compiles | ✅ green |
| `agent-ebpf` links to a loadable BPF object (release) | ✅ 15 KB eBPF ELF via bpf-linker |
| Full `sentinel-agent` binary builds (eBPF embedded) | ✅ 8.9 MB release binary |
| BPF verifier accepts the programs on a live kernel | ⚠️ unverified — needs an actual kernel load |
| Agent emits `execve` / `openat` attributions | ❌ not implemented — only `tcp_connect` today (see "Blocker 2") |

The agent now builds (binary + eBPF object), so the next step to a real number
is loading it on a live kernel and running the capture. That run measures the
**network-egress** (`tcp_connect`) fixtures; the `execve`/`openat` fixtures will
read 0% until those probes exist (Blocker 2).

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

## Blocker 1 — agent build (RESOLVED)

The agent did not build on a clean toolchain. It now does, end to end, verified
in a Linux container:

- **Userspace** had 25 errors (aya 0.12-vs-0.13 `Ebpf` drift, goblin features, a
  jvm borrow, ptrace `null_mut` inference, an x86_64-only `regs` read, and a
  missing clap `env` feature that only surfaced on the binary). All fixed;
  `cargo build --release --bin sentinel-agent` links and **75/75** lib tests
  pass. A `Cargo.lock` is committed so the dependency set can't drift unnoticed
  again.
- **`agent-ebpf`** had the same aya 0.13 `LpmTrie` `Key<K>` drift (fixed) and a
  real **BPF 512-byte stack overflow** in `sentinel_python_eval_frame` — the
  CPython uprobe stacked a 256-byte filename buffer plus a ~288-byte event
  struct. Refactored to write directly into the reserved ring-buffer entry; the
  release BPF build now links a **15 KB eBPF ELF** via `bpf-linker`.
- The full `sentinel-agent` release binary (8.9 MB) builds with that object
  embedded via `include_bytes!`.

Reproduce (in a Linux container; toolchain is `nightly + rust-src`, `bpf-linker`,
`llvm-dev`):
```bash
cd agent/agent-ebpf
cargo +nightly build --target bpfel-unknown-none -Z build-std=core --release
cp ../target/bpfel-unknown-none/release/agent \
   <repo>/target/bpfel-unknown-none/release/agent   # where include_bytes! looks
cd .. && cargo build --release --bin sentinel-agent
```

**Caveats that remain (not build blockers):**
- The **runtime BPF verifier on a live kernel is the final judge** — a clean
  `bpf-linker` link clears the static stack-size check, but only an actual
  kernel load confirms the programs verify. That's the next validation step,
  best done in a privileged container / Lima VM (see above).
- **Debug** BPF builds still overflow the stack (no inlining); build the eBPF
  object in **release**. The release path is what CI and the capture use.
- An LLVM-version warning is benign (rustc nightly ships LLVM 22; apt
  `bpf-linker` linked LLVM 19) — `bpf-linker` falls back and links cleanly.

## Blocker 2 — only `tcp_connect` is attributed today

The eBPF side hooks `tcp_connect` (kprobe) + `socket_connect` (LSM). There are
no `execve`/`openat` probes, and `process_event` is the only path that calls
`submit_event`. So the `*_exec` (execve) and `*_openat` (openat) ground-truth
fixtures describe attribution that isn't built yet (PROCESS_SPAWN / FILE_WRITE).
They're correct *targets*; closing them is a probe-side feature, tracked
separately from the sink.
