# Package→Syscall Attribution Accuracy Harness (SEN-45, Wedge 1)

This harness measures Sentinel's marquee claim: for every syscall the
agent observes, it resolves the **attribution tuple**
`(ecosystem, package, version, source_file, line)` keyed to the syscall.
Methodology, the 95% gate, and the <90% falsifier are in
[`docs/wedge-1-accuracy.md`](../../../docs/wedge-1-accuracy.md).

## Layout

```
attribution/
├── run.sh                 # entrypoint: local (score-only) or --ci (capture+gate)
├── capture.sh             # per-runtime: build workload, run under agent, emit NDJSON
├── runner/                # Go scorer: diffs observed vs ground truth, enforces gate
│   ├── main.go            #   table + gate, exit non-zero below 95%
│   ├── score.go           #   full-tuple multiset match
│   └── score_test.go      #   unit tests for the diff logic (run anywhere)
├── python/  node/  go/  jvm/  native/
│   ├── workload_*.{py,js,go,java,c}   # synthetic workloads making KNOWN syscalls
│   ├── *.truth.yaml                    # hand-authored ground truth (committed)
│   └── *.observed.json                 # agent output (CI artifact, gitignored)
└── ci-workflow.yml        # documented CI job spec (NOT wired into .github; see below)
```

Each runtime has ≥2 workloads. The JVM runtime's second workload is the
Kotlin fixture owned by SEN-46 (`agent/tests/fixtures/kotlin/`), scored via
`jvm/kotlin_fixture.truth.yaml`.

## What runs where

| Step | Local dev host (macOS/any) | CI (Linux 6.6) |
|---|---|---|
| Build workloads | skipped | ✅ per-runtime toolchain |
| Run under agent (eBPF) | **cannot** — no kernel/CAP_BPF | ✅ |
| Capture `*.observed.json` | skipped | ✅ `capture.sh <rt>` |
| Score vs ground truth | ✅ (Go runs anywhere) | ✅ |
| Enforce 95% gate | only over committed fixtures | ✅ `--require-observed` |

```bash
./run.sh          # local: score whatever observed fixtures exist; missing = SKIP
./run.sh --ci     # CI: capture under the agent, then hard-gate at 95%
cd runner && go test ./...   # diff logic, runs anywhere
```

A runtime with ground truth but no observations is `SKIP` locally and a
hard **0%** (gate failure) under `--ci`, so CI cannot silently pass by
producing nothing.

## Ground-truth schema

See `runner/score.go` (`Attribution` / `GroundTruth`). YAML field names
map to the agent's emitted JSON (`proto sentinel.v1.Event` attribution
block): `ecosystem→language`, `package→package_name`,
`version→package_version`, `source_file→file_name`, `line→line_number`,
`syscall→syscall_name`.

Some target syscalls/fields the agent does not emit yet (see the coverage
table in `docs/wedge-1-accuracy.md`): `package_version`, `line`, and the
`openat`/`execve` attribution paths. These remain in the ground truth as
the falsifiable target and are tracked by the agent-emit follow-up
tickets; the delta to a full green is the Q4 Bet-1 burndown.

## CI integration

`ci-workflow.yml` in this directory is the **reference job spec**, kept
here on purpose rather than dropped into `.github/workflows/` so it does
not collide with the existing CI until the kernel-matrix infrastructure
(SEN-11) lands. When SEN-11 is ready, lift it into `.github/workflows/`.
It targets `ubuntu-24.04`, installs the five runtime toolchains, builds
the agent, runs `./run.sh --ci`, and uploads `attrbench-accuracy.txt`.
