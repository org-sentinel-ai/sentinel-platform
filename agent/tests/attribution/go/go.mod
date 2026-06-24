// Module for the Go attribution workloads (SEN-45).  Standalone, like
// the runner module — not part of the root go.mod workspace.
//
// NOTE: each workload_*.go is its own `package main` with its own
// main().  They are NOT meant to co-compile via `go build ./...`; the
// CI launcher builds each one individually:
//
//   go build -trimpath -o workload_connect ./workload_connect.go
//   go build -trimpath -o workload_exec    ./workload_exec.go
//
// The `ignore` build constraint on each file keeps `go vet ./...` and
// `go build ./...` from trying to link two mains together while still
// allowing the explicit per-file build above (which overrides the tag).
module github.com/sentinel-ai/sentinel/agent/tests/attribution/go

go 1.23

require github.com/miekg/dns v1.1.58
