# Wedge 1 — Package→Syscall Attribution Accuracy

> **The single most defensible claim Sentinel makes:** for every syscall
> observed at the kernel boundary, we resolve *which package, at which
> version, from which source line* issued it — across five runtimes. This
> document defines how we **measure** that claim so it stays falsifiable.

References: `STRATEGY.md` §2 (wedge #1), §10 (Bet 1); `VISION.md` (the
core primitive every expansion act reuses); harness at
[`agent/tests/attribution/`](../agent/tests/attribution/); ticket SEN-45.

## What "attribution" means

For each syscall the agent observes, it resolves an **attribution tuple**:

```
(ecosystem, package_name, package_version, source_file, line)
```

keyed to the syscall that carries it (`tcp_connect`, `openat`, `execve`, …).
Accuracy for a runtime is:

```
accuracy = matched_expected_attributions / total_expected_attributions
```

where an expected attribution (hand-authored ground truth) *matches* an
observed one only when every graded field is equal. A syscall resolved to
the right package but the wrong source file is a **miss** — we do not give
partial credit per field, because the wedge claim is the *whole* tuple.

## The five runtimes

| Runtime | Agent resolver | Attribution mechanism |
|---|---|---|
| Python | `agent/src/python.rs` | CPython frame uprobe → `site-packages` path walk |
| Node.js | `agent/src/nodejs.rs` | V8 JIT perf-map symbol → `node_modules` path |
| Go | `agent/src/golang.rs` | frame-pointer unwind → module path from `.go.buildinfo` |
| JVM / Kotlin | `agent/src/jvm.rs` + `agent/jvmti-agent/` | JVMTI perf-map symbol → declaring package (Kotlin synthetic-frame stripping, SEN-46) |
| Native | `agent/src/native.rs` | DWARF / GNU build-id |

## The gate and the falsifier

- **Success criterion (SEN-45):** ≥ **95%** per-runtime accuracy on the
  corpus, enforced by the harness (`run.sh --ci`, exit non-zero below the
  gate).
- **Falsifier (STRATEGY.md §10, Bet 1):** if accuracy is **< 90%** at the
  end of Q4 2026, Bet 1 is falsified — the wedge erodes and we revisit
  strategy. We ship this benchmark *first* in Q4 precisely because it is
  the cheapest of the three strategic bets to falsify.

## How the harness runs (and what runs where)

`run.sh` has two modes (full detail in the harness
[`README.md`](../agent/tests/attribution/README.md)):

- **Local (dev host, any OS):** the agent cannot load eBPF, so only the
  Go **scorer** runs, against any committed `*.observed.json` fixtures.
  Runtimes with no observations report `SKIP` and do not fail the build.
  The scoring/diff logic itself stays reviewable here and is unit-tested
  (`runner/score_test.go`).
- **CI (Ubuntu 24.04, kernel 6.6):** each synthetic workload is built and
  run *under the agent*, the emitted attributions are captured as NDJSON,
  and the scorer enforces the gate with `--require-observed`. This CI job
  is gated on the kernel-matrix infrastructure (SEN-11).

## Current attribution coverage vs. target

The harness encodes the **full target tuple** as the north star. The
agent's emit path does not yet populate every field, so the honest
present-day picture is:

| Tuple field / syscall | Agent emits today | Target | Tracked by |
|---|---|---|---|
| `ecosystem` | ✅ | ✅ | — |
| `package_name` | ✅ | ✅ | — |
| `source_file` | ✅ | ✅ | — |
| `tcp_connect` attribution | ✅ | ✅ | — |
| `package_version` | ❌ (emitted empty) | ✅ | follow-up: agent attribution emit |
| `line` number | ❌ (hardcoded 0) | ✅ | follow-up: agent + JVMTI line capture (SEN-46) |
| `openat` / `execve` attribution | ❌ (only `tcp_connect`) | ✅ | follow-up: agent multi-syscall attribution |

**Reading this honestly:** the *static* "package → capability" half of
the wedge is strong (Go AST classification + Kotlin synthetic-frame
resolution ship in SEN-14/SEN-46). The *dynamic* "capability → syscall"
half is measured by this harness, and reaching the 95% gate on the full
tuple depends on the agent emit work above. Truth files marked
`gate: pending` (where present) document syscalls the agent cannot yet
attribute; entries without it are the today-gradable target. The accuracy
delta between "today" and the full tuple **is** the Q4 burndown for Bet 1.

## Results

Populated by CI as an artifact (`attrbench-accuracy.txt`) and summarised
here once the kernel-matrix CI (SEN-11) is live.

| Runtime | Matched | Expected | Accuracy | Status |
|---|---|---|---|---|
| python | — | — | — | pending CI |
| node | — | — | — | pending CI |
| go | — | — | — | pending CI |
| jvm | — | — | — | pending CI |
| native | — | — | — | pending CI |
