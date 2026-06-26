# Sentinel Agent — Testing Strategy

This document records what is covered by unit tests in this directory
and what requires a **real kernel**.  Note the agent (incl. unit tests) does
**not** build on macOS at all — `aya` is Linux-only — so even the unit suite
runs in a Linux container/CI, not on a dev Mac.

Two ways to exercise the kernel paths now exist (neither needs the bespoke
kernel-matrix infra):
- **Local:** a privileged container or Lima VM — the BPF programs load and
  verify. See [`tests/attribution/LOCAL_CAPTURE.md`](tests/attribution/LOCAL_CAPTURE.md).
- **CI:** `.github/workflows/attribution-accuracy.yml` builds + loads the agent
  on a real x86_64 runner on every `agent/**` PR.

---

## What the unit tests cover

| Area | Test file | What it asserts |
|---|---|---|
| cgroup parsing (containerd v2, docker v1, cri-o, legacy v1) | `tests/cgroup_test.rs` | Pod UID extraction, container ID extraction, systemd UID normalisation, rejection of non-K8s cgroups, kubelet directory cache wiring |
| Pod-context cache TTL + invalidation | `src/pod_context.rs` (module tests) | TTL eviction, `invalidate_pid` removes the entry, kubelet `etc-hosts` parser |
| V8 `--perf-basic-prof` map parser | `tests/perf_map_test.rs` + `src/nodejs.rs` module tests | Line parsing, interval lookup, `node_modules` plain + scoped (`@org/pkg`) + nested extraction, application-code returns `None` |
| Python `site-packages` → package resolver | `src/python.rs` module tests | `site-packages` and `dist-packages` walking, stdlib returns `None`, namespace package detection |
| Python interpreter detection (`is_python_binary`) | `src/python.rs` module tests | `python` / `python3` / `python3.11` accept; `bash` / `node` reject |
| Policy enforcement map evaluation (the BPF-mirror logic) | `tests/policy_map_test.rs` + `src/policy_map.rs` module tests | IMDS deny, CIDR deny, longest-prefix wins, pid-scoped rule beats wildcard, revoke isolation, port wildcards |
| Event struct ABI sizing | `src/events.rs` module test | Catches accidental layout drift between userspace and BPF |
| JVM perf-map symbol parser + interval lookup | `tests/jvm_test.rs` + `src/jvm.rs` module tests | `class.method` splitting, descriptor stripping, package extraction, perf-map hit/miss, `is_java_binary` heuristic |
| Native binary discovery + ELF parsing | `tests/native_test.rs` + `src/native.rs` module tests | `/proc` exclusion of Python / Node / Go / JVM, frame-pointer note parsing, symbol-table lookup (EXEC + PIE), build-id extraction |

The full suite runs with:

```bash
cd agent && cargo test --lib    # in a Linux container — does NOT build on macOS
```

No root and no kernel features needed — but Linux is required (aya is Linux-only).

---

## Deferred to real-kernel testing

The following must be validated on a Linux host with the appropriate
kernel features.  Each item lists the **minimum kernel version** and
**the failure mode** if it regresses.

### 1. BPF program loading + verifier pass

- **Requires**: Linux 5.13+ (CO-RE + BTF), `CAP_BPF` + `CAP_PERFMON`,
  `/sys/kernel/btf/vmlinux` mounted.
- **Coverage**: `Ebpf::load(...)` succeeds; verifier accepts each
  program.  Verifier rejection rewinds to the responsible probe and
  blocks the agent from starting.
- **Status: VALIDATED.** The programs (kprobe, CPython uprobe, and the
  `bpf_get_stackid` stack capture) load and the verifier accepts them on a live
  6.12 kernel — confirmed in a privileged container.
- **How to run**: build the eBPF object with
  `cd agent/agent-ebpf && cargo +nightly build --target bpfel-unknown-none -Z build-std=core --release`
  (needs `bpf-linker`), build the agent, then run it privileged. Full recipe in
  [`tests/attribution/LOCAL_CAPTURE.md`](tests/attribution/LOCAL_CAPTURE.md).
  There is no `cargo xtask`.

### 2. `lsm/socket_connect` attach

- **Requires**: Linux 5.7+ with `CONFIG_BPF_LSM=y` and `bpf` listed in
  `/sys/kernel/security/lsm`.
- **Coverage**: `try_attach_lsm` returns `Ok(())`; a connect attempt
  to a deny-listed `(ip, port)` actually returns `-EPERM` to userspace.
- **How to run**: Ubuntu 22.04+/24.04 baseline; deploy via the Helm
  chart with `enforcement.enabled=true`; run the IMDS SSRF reproducer
  in `corpus/victim-python` and assert the curl returns `EPERM`.
- **Why we cannot unit-test**: Aya's `Lsm` program type calls
  `bpf(BPF_PROG_LOAD)` which only succeeds against a live kernel.

### 3. Kprobe fallback enforcement (`bpf_send_signal(SIGKILL)`)

- **Requires**: Linux 5.3+ (when `bpf_send_signal` shipped).  Tested
  on kernels *without* `CONFIG_BPF_LSM` so the LSM path fails to
  attach and the fallback is exercised.
- **Coverage**: matched connect attempts result in the offending
  process being killed.  The userspace `EnforcementCapabilities`
  surfaces `lsm_available=false, kprobe_fallback=true`.
- **How to run**: deploy on Amazon Linux 2 (5.10 kernel without
  `BPF_LSM`); run the IMDS reproducer; verify the process exits with
  signal 9.

### 4. CPython uprobe attach + frame read

- **Requires**: Linux uprobe support + `CAP_SYS_PTRACE` to read
  `/proc/<pid>/mem` for fallback parsing.  Userspace `addr2line` /
  DWARF crate is **not** currently shipped — we use a bounded
  `bpf_probe_read_user_str` capture in BPF for the common path.
- **Coverage**: `attach_python_uprobes_loop` discovers each interpreter
  via `/proc/<pid>/exe`, calls `up.attach("_PyEval_EvalFrameDefault",
  ..., &binary)`.  The first event after attach must include a
  non-empty `co_filename`.
- **Why we cannot unit-test**: uprobe attach calls `bpf(BPF_LINK_CREATE)`
  which fails outside a privileged Linux process.
- **Layout caveat**: the BPF program uses CPython 3.11 struct offsets
  (`f_code` at +0x28, `co_filename` at +0x60, payload at +0x30).
  CPython 3.10 and 3.12 differ; the userspace registry will need to
  pick the offset table per-interpreter once we add the libpython
  version detection helper.

### 5. Node.js perf-map → IP correlation

- **Requires**: the target Node process started with
  `--perf-basic-prof` or `--perf-prof`.  Otherwise `/tmp/perf-<pid>.map`
  is empty and resolution returns `None`.
- **Coverage**: the userspace parser is unit-tested.  The kernel-side
  IP capture (`user_ip` field of `ConnectEvent`) is currently always
  zero — full frame-pointer walking in BPF is deferred to the next
  iteration; instead userspace reads `/proc/<pid>/stat` -> `kstkesp`.
- **Why deferred**: walking the V8 stack requires either reliable
  frame pointers (Node was historically built without `-fno-omit-frame-pointer`)
  or libunwind, both of which need real-kernel and real-Node setup.

### 6. JVM perf-map → IP correlation

- **Requires**: the target JVM started with the Sentinel JVMTI agent
  (`-agentpath:/opt/sentinel/libsentinel_jvmti.so`) or with
  async-profiler.  Otherwise `/tmp/perf-<pid>.map` is empty and
  resolution returns `None`.
- **Coverage**: `discover_jvm_pids` finds the process via `/proc`
  heuristics (`comm`, `cmdline`, `exe`).  The userspace parser resolves
  `user_ip` into `class_name`, `method_name`, and `package_name`.
- **Why deferred**: the JVMTI agent must be loaded into a live JVM.
  The `attach_all` stub currently logs intent but does not perform real
  `jcmd` / `ptrace` injection.  Full validation requires a Linux host
  with a running Java process and `CAP_SYS_PTRACE`.

### 7. Go runtime attribution (`/tmp/perf-<pid>.map` + ELF symbol fallback)

- **Requires**: Linux with `/proc/<pid>/maps` readable and optionally
  `/tmp/perf-<pid>.map` if the binary was built with an exported symbol
  table.
- **Coverage**: `discover_go_pids` detects Go binaries via the
  `.go.buildinfo` ELF section or `comm` heuristic.  `resolve_frame`
  looks up the IP in the perf-map cache, then falls back to ELF
  symbol-table resolution.  The first event after a Go `tcp_connect`
  must include a non-empty `function` when symbols are available.
- **Why deferred**: the BPF uprobe on `runtime.casgstatus` and the
  `g->goid`/`g->stktopsp` reads are not yet implemented; userspace
  resolution currently relies on `user_ip` from the kprobe path.

### 8. `sched/sched_process_exit` tracepoint

- **Coverage**: the BPF program calls `PYTHON_LAST_FRAME.remove(&tgid)`
  on every task exit.  Real-kernel test: spawn a Python process, kill
  it, verify the map entry is gone via `bpftool map dump`.

### 9. `AUDIT_EVENTS` ringbuf

- **Coverage**: when the LSM hook denies a connect we expect an
  `AuditEvent` to land on the audit ringbuf.  Validated on real kernel
  by hitting a deny-listed endpoint and reading the ringbuf userspace.

### 10. Native frame-pointer unwinding + `/proc/<pid>/maps` symbol resolution

- **Requires**: Linux with `CAP_SYS_PTRACE` (for `ptrace` attach / `process_vm_readv`).
- **Coverage**: `resolve_frame` for a native PID with `user_ip != 0` returns a
  `NativeFrameInfo` whose `binary_path` matches the mapped binary in
  `/proc/<pid>/maps` and whose `function_name` is resolved from the ELF
  `.symtab` or `.dynsym`.  When the binary has frame pointers (detected
  via `.note.gnu.property`), the `rbp` chain is walked with
  `ptrace(PTRACE_GETREGS)` + `process_vm_readv` up to 16 frames.
- **How to run**: compile a small C binary with `-fno-omit-frame-pointer`,
  start it, trigger a `tcp_connect`, and verify the agent event contains
  the correct function name and binary path.
- **Why we cannot unit-test**: `ptrace` and `process_vm_readv` require a
  live, ptrace-able process.  The mock tests in `tests/native_test.rs`
  validate ELF parsing but cannot exercise the actual memory reads.
- **Portability note**: `resolve_frame` and `has_frame_pointers` are
  `#[cfg(target_os = "linux")]`-gated, and the frame-pointer walk is
  x86_64-only — but the agent does not build on macOS at all (aya is
  Linux-only), so this is academic; build/test on Linux.

### 11. XDP ingress filtering (`sentinel_xdp_ingress`)

- **Requires**: Linux 5.2+ (when XDP redirect + `BPF_PROG_TYPE_XDP`
  shipped), `CAP_NET_ADMIN` + `CAP_NET_RAW`, and a physical or
  SR-IOV NIC (veth pairs typically reject XDP attach).
- **Coverage**: packets from blocklisted source IPs/CIDRs are dropped
  at the NIC driver layer before reaching the network stack.
  `XDP_STATS` map tracks dropped vs passed counters.
- **How to run**:
  1. Build (Linux): the eBPF object (`cd agent/agent-ebpf && cargo +nightly
     build --target bpfel-unknown-none -Z build-std=core --release`, needs
     `bpf-linker`) then `cargo build --release` — there is no `cargo xtask`.
  2. Start agent with `--enable-xdp --xdp-interface eth0` (or the
     relevant host interface).
  3. Add a blocklist entry via the agent API or by manually writing
     to the `IP_BLOCKLIST` LPM trie with `bpftool`.
  4. Generate traffic from the blocked source IP and verify it does
     not reach the host (e.g. `tcpdump` on the interface shows the
     packets, but they never surface in `nftables` / `iptables`
     counters).
  5. Read stats: `bpftool map dump name XDP_STATS` should show
     index 0 (dropped) incrementing.
- **Why we cannot unit-test**: `Xdp::attach()` calls the `bpf()`
  syscall with `BPF_PROG_LOAD` + `BPF_LINK_CREATE`; both require a
  live kernel with a compatible NIC driver.
- **Portability note**: `XdpManager` is `#[cfg(target_os = "linux")]`-gated and
  XDP is opt-in (`enable_xdp` defaults false). The eBPF program ships in the same
  `agent` BPF object as the kprobe/LSM programs. (The agent does not build on
  macOS regardless — aya is Linux-only.)

---

## CI matrix (planned)

These run on GitHub Actions self-hosted runners that the founder
provisions in Week 3:

| Runner | Kernel | LSM | Notes |
|---|---|---|---|
| `ubuntu-22.04` | 5.15 | yes | Baseline. `CONFIG_BPF_LSM=y`. |
| `ubuntu-24.04` | 6.8 | yes | Modern containerd + cgroup v2. |
| `amazonlinux-2023` | 6.1 | yes | AL2023 ships BPF LSM. |
| `amazonlinux-2` | 5.10 | **no** | Used to validate the SIGKILL fallback path. |
| `bottlerocket-1.20` | 6.6 | yes | Fleet target. |

Until those runners exist, kernel-side coverage is the founder's
manual test loop on a Hetzner AX102 + a kind cluster.

---

## How to add a new kernel-side test

1. Add a userspace assertion in `agent/tests/`.
2. Mark the corresponding kernel behaviour as **deferred** here.
3. Add an entry to the integration-test runbook in
   `corpus/<scenario>/README.md` that exercises the kernel side.
4. When CI runners are live, port the runbook to a `cargo nextest`
   integration test gated on `#[cfg(linux_kernel_tests)]`.
