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

- **Local scorer (dev host):** only the Go **scorer** runs against committed
  `*.observed.json` fixtures (the agent does not build on macOS). Runtimes with
  no observations report `SKIP`. Scoring/diff logic is unit-tested
  (`runner/score_test.go`).
- **Local capture (privileged container / Lima VM):** the full capture *does*
  run on a real kernel locally — the BPF programs load and verify. Recipe in
  [`agent/tests/attribution/LOCAL_CAPTURE.md`](../agent/tests/attribution/LOCAL_CAPTURE.md).
- **CI (live):** `.github/workflows/attribution-accuracy.yml` runs the full
  capture on a real **x86_64** kernel on every `agent/**` PR — builds the eBPF
  object (bpf-linker), builds the agent, loads it, runs each workload under it,
  captures NDJSON, scores with `--require-observed`, and uploads the
  `attrbench-accuracy` report. (Was previously gated on the never-built
  kernel-matrix infra; it is now live.)

## Current attribution coverage vs. target

The harness encodes the **full target tuple** as the north star, and the **live
x86_64 CI run currently scores 0% on every runtime** (see Results). Reading the
agent's emit path honestly, the gaps are structural — not just missing fields:

| Gap | State | Why it zeroes rows |
|---|---|---|
| userspace stack capture | **spine landed** (`bpf_get_stackid` + `STACK_TRACE` map; userspace frame-walk wired) | `user_ip` was hardcoded 0, so node/go/jvm/native never entered a resolver |
| Python resolver | stub (`read_co_filename` → `Unsupported`); `PYTHON_FRAMES` ringbuf unconsumed | python never resolves a frame |
| `package_version` | never set by any resolver arm | the exact-match scorer zeroes every non-native row |
| `line` number | hardcoded 0 (CPython line decode unimplemented) | python / jvm rows miss |
| `openat` / `execve` | only `tcp_connect` is hooked | the second fixtures of python/native (openat) and node/go (execve) are unmatchable |
| offsets | struct-sock + CPython 3.11 **literals**, no CO-RE/BTF | breaks on arm64 and non-3.11 Python |

The sequenced plan to take each runtime from 0% → ≥95% (spine → native → python →
node → go → jvm, then CO-RE/BTF portability + SLM throughput) is the active
engineering track; the spine is implemented and verified loading on a live kernel.

**Reading this honestly:** the *static* "package → capability" half of
the wedge is strong (Go AST classification + Kotlin synthetic-frame
resolution ship in SEN-14/SEN-46). The *dynamic* "capability → syscall"
half is measured by this harness, and reaching the 95% gate on the full
tuple depends on the agent emit work above. Truth files marked
`gate: pending` (where present) document syscalls the agent cannot yet
attribute; entries without it are the today-gradable target. The accuracy
delta between "today" and the full tuple **is** the Q4 burndown for Bet 1.

## Results

First live x86_64 capture (2026-06, `attribution-accuracy.yml`,
`attrbench-accuracy` artifact) — the **honest baseline**:

| Runtime | Matched | Expected | Accuracy | Status |
|---|---|---|---|---|
| python | 0 | 2 | 0.00% | FAIL |
| node | 0 | 3 | 0.00% | FAIL |
| go | 0 | 2 | 0.00% | FAIL |
| jvm | 0 | 2 | 0.00% | FAIL |
| native | 0 | 2 | 0.00% | FAIL |

**0% across all five.** The capture pipeline, BPF load, and scorer all work; the
agent's emit path is the gap (see "coverage vs. target" above). This number is
the scoreboard for the engineering track — each phase should turn one row green.
