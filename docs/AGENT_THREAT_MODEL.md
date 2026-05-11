# Sentinel Agent Threat Model

## Privilege Requirements

The Sentinel node agent requires **privileged** access because it loads eBPF
programs into the kernel and attaches uprobes to arbitrary processes.

| Capability | Why Required | Risk If Leaked |
|---|---|---|
| `SYS_ADMIN` | `bpf()` syscall, `perf_event_open()` | Full host compromise |
| `BPF` (5.8+) | Modern BPF syscall gate | Can load arbitrary BPF |
| `PERFMON` (5.8+) | Tracepoint / kprobe attach | Can snoop all syscalls |
| `SYS_PTRACE` | uprobe attach to process memory | Can read process memory |
| `NET_ADMIN` | XDP / tc BPF attach | Can intercept all traffic |

## Attack Surface

1. **eBPF verifier bypass** — If an attacker compromises the agent container,
   they can load malicious BPF. Mitigation: agent container is single-purpose,
   minimal image (distroless), no shell.

2. **Ringbuf overflow** — A flood of events could exhaust kernel memory.
   Mitigation: token-bucket sampling in BPF (Week 7).

3. **Credential exfil via uprobe** — Reading process memory for frame
   resolution could expose secrets. Mitigation: only read `co_filename`
   pointers, never user data buffers.

## hostPID=true

Required so that `/proc/<pid>` inside the container refers to host processes.
Without this, BPF uprobes on `victim-python` would resolve to the agent's
own PID namespace.
