// Command attrbench is the polyglot package-attribution accuracy
// benchmark harness for Wedge 1 (SEN-45).
//
// For every syscall the Sentinel agent observes it resolves an
// attribution tuple — (ecosystem, package, version, source_file, line) —
// by walking the runtime's stack (see agent/src/{python,nodejs,golang,
// jvm,native}.rs).  This harness measures how often that resolution
// matches a hand-authored ground truth.
//
// Pipeline (one pass per runtime subdirectory):
//
//  1. Read every `*.truth.yaml` ground-truth file in the runtime dir.
//     Each describes one synthetic workload and the attribution we
//     expect the agent to emit for each KNOWN syscall it makes.
//  2. Read the attributions the agent actually emitted, captured as
//     newline-delimited JSON (NDJSON) — one object per syscall — whose
//     fields mirror proto sentinel.v1.Event's attribution block.  In CI
//     the agent writes this file while the workload runs under it (see
//     README.md "What runs where"); locally a `*.observed.json` fixture
//     may stand in so the diff logic itself stays reviewable.
//  3. Match each expected syscall against the observed set and compute
//     per-runtime accuracy = matched / expected.
//  4. Print a table and exit non-zero if ANY runtime is below the gate
//     (default 95%).
//
// The harness is deterministic: workloads, ground truth, and the match
// key are all fixed, so the same observed input always yields the same
// accuracy.
package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"sort"
)

// gateDefault is the accuracy floor every runtime must clear.  Wedge 1's
// success criterion is ">=95% attribution accuracy across 5 runtimes";
// the falsifier (<90% at end of Q4) is documented in
// docs/wedge-1-accuracy.md.
const gateDefault = 0.95

// runtimes is the fixed, ordered set of ecosystems under test.  Order is
// load-bearing only for deterministic table output.
var runtimes = []string{"python", "node", "go", "jvm", "native"}

func main() {
	var (
		root = flag.String("root", ".", "attribution harness root (contains per-runtime dirs)")
		gate = flag.Float64("gate", gateDefault, "minimum per-runtime accuracy required to pass")
		// When set, runtimes with no observed-attribution file are
		// treated as accuracy 0 and fail the gate.  When unset (the
		// default for local reviews where the agent cannot run), a
		// runtime with no observations is reported as SKIP and does not
		// fail the build.  CI passes --require-observed.
		requireObserved = flag.Bool("require-observed", false, "fail runtimes that produced no observed attributions")
	)
	flag.Parse()

	results := make([]runtimeResult, 0, len(runtimes))
	for _, rt := range runtimes {
		res, err := scoreRuntime(filepath.Join(*root, rt), rt, *requireObserved)
		if err != nil {
			fmt.Fprintf(os.Stderr, "attrbench: %s: %v\n", rt, err)
			os.Exit(2)
		}
		results = append(results, res)
	}

	printTable(results, *gate)

	failed := false
	for _, r := range results {
		if r.skipped {
			continue
		}
		if r.accuracy() < *gate {
			failed = true
		}
	}
	if failed {
		fmt.Fprintf(os.Stderr, "\nFAIL: at least one runtime is below the %.0f%% attribution gate\n", *gate*100)
		os.Exit(1)
	}
	fmt.Printf("\nPASS: all measured runtimes meet the %.0f%% attribution gate\n", *gate*100)
}

func printTable(results []runtimeResult, gate float64) {
	fmt.Printf("%-10s %8s %8s %9s  %s\n", "RUNTIME", "MATCHED", "EXPECTED", "ACCURACY", "STATUS")
	fmt.Println("---------- -------- -------- ---------  ------")
	for _, r := range results {
		status := "PASS"
		acc := "    n/a"
		switch {
		case r.skipped:
			status = "SKIP"
		default:
			acc = fmt.Sprintf("%7.2f%%", r.accuracy()*100)
			if r.accuracy() < gate {
				status = "FAIL"
			}
		}
		fmt.Printf("%-10s %8d %8d %9s  %s\n", r.runtime, r.matched, r.expected, acc, status)
	}
}

// sortedKeys is a tiny determinism helper used by the diff reporter.
func sortedKeys(m map[string]int) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
