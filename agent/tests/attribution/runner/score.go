package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"gopkg.in/yaml.v3"
)

// Attribution is the resolution tuple the agent attaches to one observed
// syscall.  Field names and semantics mirror the attribution block of
// proto sentinel.v1.Event (see proto/sentinel/v1/event.proto) and the
// EventBuilder calls in agent/src/lib.rs:
//
//	language       -> Event.language        ("python"|"nodejs"|"go"|"jvm"|"native")
//	package_name   -> Event.package_name
//	package_version-> Event.package_version
//	source_file    -> Event.file_name
//	line           -> Event.line_number
//	syscall        -> Event.syscall_name    (e.g. "tcp_connect", "openat", "execve")
//
// `syscall` is not strictly part of the attribution tuple but is the key
// that ties an expected attribution to the observed event that carries
// it, so it lives here too.
type Attribution struct {
	Ecosystem      string `yaml:"ecosystem" json:"language"`
	PackageName    string `yaml:"package" json:"package_name"`
	PackageVersion string `yaml:"version" json:"package_version"`
	SourceFile     string `yaml:"source_file" json:"file_name"`
	Line           int    `yaml:"line" json:"line_number"`
	Syscall        string `yaml:"syscall" json:"syscall_name"`
}

// matchKey is the canonical identity used to pair an expected attribution
// with an observed one.  We deliberately key on the full tuple: a syscall
// resolved to the right package but the wrong source file is a miss, so
// every field that the agent claims to recover participates.
func (a Attribution) matchKey() string {
	return strings.Join([]string{
		a.Ecosystem,
		a.PackageName,
		a.PackageVersion,
		a.SourceFile,
		fmt.Sprintf("%d", a.Line),
		a.Syscall,
	}, "\x1f")
}

// GroundTruth is one `*.truth.yaml` document: a single synthetic workload
// plus the attributions it is expected to produce.
type GroundTruth struct {
	// Workload is the path (relative to the runtime dir) of the source
	// file run under the agent, e.g. "workload_connect.py".
	Workload string `yaml:"workload"`
	// Description is human prose explaining what syscalls the workload
	// makes and why the expected attribution is what it is.
	Description string `yaml:"description"`
	// Expected is the list of attributions the agent should emit, one
	// per KNOWN syscall the workload performs.
	Expected []Attribution `yaml:"expected"`
}

// runtimeResult aggregates the score for one ecosystem across all of its
// workloads.
type runtimeResult struct {
	runtime  string
	matched  int
	expected int
	// skipped is true when no observed-attribution file was present and
	// --require-observed was not set (the local-review path).
	skipped bool
}

func (r runtimeResult) accuracy() float64 {
	if r.expected == 0 {
		return 0
	}
	return float64(r.matched) / float64(r.expected)
}

// scoreRuntime loads every `*.truth.yaml` ground-truth file in dir,
// loads any `*.observed.json` NDJSON the agent emitted, and computes the
// match score.
func scoreRuntime(dir, runtime string, requireObserved bool) (runtimeResult, error) {
	res := runtimeResult{runtime: runtime}

	truths, err := loadGroundTruth(dir)
	if err != nil {
		return res, err
	}
	for _, gt := range truths {
		res.expected += len(gt.Expected)
	}

	observed, observedFound, err := loadObserved(dir)
	if err != nil {
		return res, err
	}
	if !observedFound {
		if requireObserved && res.expected > 0 {
			// CI: a runtime with ground truth but no observations is a
			// hard miss — accuracy stays 0 and trips the gate.
			return res, nil
		}
		res.skipped = true
		return res, nil
	}

	// Bag-of-tuples match: each expected attribution consumes at most one
	// observed attribution with the same matchKey.  Using a multiset
	// avoids double-counting when a workload makes the same syscall from
	// the same site more than once.
	have := map[string]int{}
	for _, o := range observed {
		have[o.matchKey()]++
	}
	for _, gt := range truths {
		for _, e := range gt.Expected {
			k := e.matchKey()
			if have[k] > 0 {
				have[k]--
				res.matched++
			}
		}
	}
	return res, nil
}

// loadGroundTruth reads and parses every `*.truth.yaml` in dir.
func loadGroundTruth(dir string) ([]GroundTruth, error) {
	matches, err := filepath.Glob(filepath.Join(dir, "*.truth.yaml"))
	if err != nil {
		return nil, err
	}
	out := make([]GroundTruth, 0, len(matches))
	for _, m := range matches {
		raw, err := os.ReadFile(m)
		if err != nil {
			return nil, fmt.Errorf("read %s: %w", m, err)
		}
		var gt GroundTruth
		if err := yaml.Unmarshal(raw, &gt); err != nil {
			return nil, fmt.Errorf("parse %s: %w", m, err)
		}
		out = append(out, gt)
	}
	return out, nil
}

// loadObserved reads every `*.observed.json` NDJSON file in dir.  Each
// line is one JSON attribution object.  Returns (attrs, found, err);
// found is false when no observed file exists at all.
func loadObserved(dir string) ([]Attribution, bool, error) {
	matches, err := filepath.Glob(filepath.Join(dir, "*.observed.json"))
	if err != nil {
		return nil, false, err
	}
	if len(matches) == 0 {
		return nil, false, nil
	}
	var out []Attribution
	for _, m := range matches {
		raw, err := os.ReadFile(m)
		if err != nil {
			return nil, true, fmt.Errorf("read %s: %w", m, err)
		}
		dec := json.NewDecoder(strings.NewReader(string(raw)))
		for dec.More() {
			var a Attribution
			if err := dec.Decode(&a); err != nil {
				return nil, true, fmt.Errorf("decode %s: %w", m, err)
			}
			out = append(out, a)
		}
	}
	return out, true, nil
}
