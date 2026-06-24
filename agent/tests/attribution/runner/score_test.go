package main

import (
	"os"
	"path/filepath"
	"testing"
)

func writeFile(t *testing.T, dir, name, body string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
		t.Fatalf("write %s: %v", name, err)
	}
}

func TestMatchKeyIsFullTuple(t *testing.T) {
	a := Attribution{Ecosystem: "python", PackageName: "requests", PackageVersion: "2.31.0", SourceFile: "/x/sessions.py", Line: 42, Syscall: "tcp_connect"}
	b := a
	b.SourceFile = "/x/other.py"
	if a.matchKey() == b.matchKey() {
		t.Fatal("differing source_file must produce differing match keys")
	}
}

func TestScoreRuntimePerfectMatch(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "w.truth.yaml", `
workload: w.py
description: connects out from requests
expected:
  - ecosystem: python
    package: requests
    version: 2.31.0
    source_file: /usr/lib/python3.11/site-packages/requests/sessions.py
    line: 712
    syscall: tcp_connect
`)
	// Observed NDJSON with the agent's JSON field names.
	writeFile(t, dir, "w.observed.json", `
{"language":"python","package_name":"requests","package_version":"2.31.0","file_name":"/usr/lib/python3.11/site-packages/requests/sessions.py","line_number":712,"syscall_name":"tcp_connect"}
`)
	res, err := scoreRuntime(dir, "python", true)
	if err != nil {
		t.Fatal(err)
	}
	if res.expected != 1 || res.matched != 1 {
		t.Fatalf("want 1/1, got %d/%d", res.matched, res.expected)
	}
	if res.accuracy() != 1.0 {
		t.Fatalf("want accuracy 1.0, got %v", res.accuracy())
	}
}

func TestScoreRuntimeWrongFileMisses(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "w.truth.yaml", `
workload: w.py
expected:
  - ecosystem: python
    package: requests
    version: 2.31.0
    source_file: /a/sessions.py
    line: 712
    syscall: tcp_connect
`)
	writeFile(t, dir, "w.observed.json", `{"language":"python","package_name":"requests","package_version":"2.31.0","file_name":"/WRONG/sessions.py","line_number":712,"syscall_name":"tcp_connect"}`)
	res, err := scoreRuntime(dir, "python", true)
	if err != nil {
		t.Fatal(err)
	}
	if res.matched != 0 {
		t.Fatalf("wrong file must miss; got matched=%d", res.matched)
	}
}

func TestScoreRuntimeNoObservedSkipsLocally(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "w.truth.yaml", `
workload: w.py
expected:
  - ecosystem: python
    package: requests
    version: 2.31.0
    source_file: /a/sessions.py
    line: 1
    syscall: tcp_connect
`)
	// requireObserved=false -> SKIP, does not fail.
	res, err := scoreRuntime(dir, "python", false)
	if err != nil {
		t.Fatal(err)
	}
	if !res.skipped {
		t.Fatal("missing observed file should SKIP when not required")
	}
}

func TestScoreRuntimeNoObservedFailsInCI(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "w.truth.yaml", `
workload: w.py
expected:
  - ecosystem: python
    package: requests
    version: 2.31.0
    source_file: /a/sessions.py
    line: 1
    syscall: tcp_connect
`)
	// requireObserved=true -> not skipped, accuracy 0.
	res, err := scoreRuntime(dir, "python", true)
	if err != nil {
		t.Fatal(err)
	}
	if res.skipped {
		t.Fatal("missing observed file must NOT skip under --require-observed")
	}
	if res.accuracy() != 0 {
		t.Fatalf("want accuracy 0, got %v", res.accuracy())
	}
}

func TestMultisetAvoidsDoubleCount(t *testing.T) {
	dir := t.TempDir()
	// Two expected identical syscalls; only one observed -> 1/2.
	writeFile(t, dir, "w.truth.yaml", `
workload: w.go
expected:
  - {ecosystem: go, package: "github.com/aws/aws-sdk-go-v2/service/s3", version: v1.0.0, source_file: /app/main, line: 0, syscall: tcp_connect}
  - {ecosystem: go, package: "github.com/aws/aws-sdk-go-v2/service/s3", version: v1.0.0, source_file: /app/main, line: 0, syscall: tcp_connect}
`)
	writeFile(t, dir, "w.observed.json", `{"language":"go","package_name":"github.com/aws/aws-sdk-go-v2/service/s3","package_version":"v1.0.0","file_name":"/app/main","line_number":0,"syscall_name":"tcp_connect"}`)
	res, err := scoreRuntime(dir, "go", true)
	if err != nil {
		t.Fatal(err)
	}
	if res.matched != 1 || res.expected != 2 {
		t.Fatalf("want 1/2, got %d/%d", res.matched, res.expected)
	}
}

func TestSortedKeysDeterministic(t *testing.T) {
	got := sortedKeys(map[string]int{"b": 1, "a": 1, "c": 1})
	want := []string{"a", "b", "c"}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("sortedKeys not sorted: %v", got)
		}
	}
}
