# Sentinel Agent — Testing Strategy

This document records what is covered by unit tests in this directory
and what is **explicitly deferred** to real-kernel testing.  It exists
because eBPF / kernel features cannot be exercised on a macOS dev host
or in a CI runner that lacks `CONFIG_BPF_LSM`; the only way to validate
them is on a target kernel.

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

The full suite runs with:

```bash
cargo test -p agent
```

No root, no kernel features, no Linux required.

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
- **How to run**: build with `cargo xtask build-ebpf` then
  `sudo cargo run -- --node-name test`; check journalctl for `verifier
  rejected ...`.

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

### 6. `sched/sched_process_exit` tracepoint

- **Coverage**: the BPF program calls `PYTHON_LAST_FRAME.remove(&tgid)`
  on every task exit.  Real-kernel test: spawn a Python process, kill
  it, verify the map entry is gone via `bpftool map dump`.

### 7. `AUDIT_EVENTS` ringbuf

- **Coverage**: when the LSM hook denies a connect we expect an
  `AuditEvent` to land on the audit ringbuf.  Validated on real kernel
  by hitting a deny-listed endpoint and reading the ringbuf userspace.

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
