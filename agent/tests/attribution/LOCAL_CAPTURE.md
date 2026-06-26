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
| Userspace agent compiles + lib tests | ✅ green (72/75; 3 pre-existing failures, see below) |
| `agent-ebpf` Rust compiles | ✅ green |
| **`agent-ebpf` links to a loadable BPF object** | ❌ **blocked** — BPF stack-size violation, see "Blocker 1" |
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

## Blocker 1 — `agent-ebpf` does not yet link to a loadable BPF object

**Resolved (committed):** the agent crates no longer had a clean-toolchain
build. The userspace crate had 25 errors (aya 0.12-vs-0.13 `Ebpf` drift, goblin
features, a jvm borrow, ptrace `null_mut` inference, an x86_64-only `regs` read)
— all fixed; `cargo build --lib` is green and 72/75 lib tests pass. A
`Cargo.lock` is now committed so the dependency set can't drift unnoticed again.
The `agent-ebpf` crate had the same aya 0.13 `LpmTrie` `Key<K>` drift — also
fixed; its **Rust compiles**.

**Still blocked:** building `agent-ebpf` to a loadable BPF object. The toolchain
itself works — `cargo install bpf-linker` succeeds, and a nightly +
`-Z build-std=core` build for `bpfel-unknown-none` reaches the link step. It
fails there on a real **BPF stack-size violation**:

```
ERROR llvm: in function sentinel_python_eval_frame:
  Looks like the BPF stack limit is exceeded. Please move large on-stack
  variables into a BPF per-cpu array map.
```

BPF programs get a 512-byte stack. `sentinel_python_eval_frame` (the CPython
uprobe) holds too much on the stack and must be refactored to use a per-cpu
array map as scratch space. This is genuine eBPF work and ideally verified on a
real kernel (the verifier is the final judge). Two notes:
- There is also an LLVM-version warning (rustc nightly ships LLVM 22; the
  apt `bpf-linker` linked LLVM 19), but `bpf-linker` falls back and runs
  codegen, so the stack-size error — not the LLVM mismatch — is the blocker.
- Until the BPF object builds, `lib.rs`'s `include_bytes!(... bpfel-.../agent)`
  has no real blob, so the *runnable* agent (vs. the lib/tests) can't be
  produced. A dummy blob lets the userspace lib + tests compile, which is how
  the sink is verified today.

Build recipe that reaches the blocker (in a Linux container):
```bash
rustup toolchain install nightly --component rust-src
cargo install bpf-linker
cd agent/agent-ebpf
cargo +nightly build --target bpfel-unknown-none -Z build-std=core --release
```

## Blocker 2 — only `tcp_connect` is attributed today

The eBPF side hooks `tcp_connect` (kprobe) + `socket_connect` (LSM). There are
no `execve`/`openat` probes, and `process_event` is the only path that calls
`submit_event`. So the `*_exec` (execve) and `*_openat` (openat) ground-truth
fixtures describe attribution that isn't built yet (PROCESS_SPAWN / FILE_WRITE).
They're correct *targets*; closing them is a probe-side feature, tracked
separately from the sink.
