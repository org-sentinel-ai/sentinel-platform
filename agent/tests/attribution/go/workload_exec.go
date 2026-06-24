// Synthetic Go attribution workload: process spawn (execve).
//
// This workload makes ONE known syscall — an execve(2) (agent
// PROCESS_SPAWN path) — issued from the Go standard library
// `os/exec` package.  The agent resolves the captured frame to a
// symbol in `os/exec` and `golang::extract_go_package()` returns
// `os/exec` as the package import path.
//
// This is the stdlib-attribution counterpart to workload_connect.go
// (third-party module): it verifies the resolver attributes correctly
// even when the owning package is part of the Go runtime/stdlib, where
// `version` is the Go toolchain version recorded in `.go.buildinfo`.
//
// The spawned command is `/bin/true` so the workload is hermetic and
// side-effect free.
//
//go:build ignore

package main

import "os/exec"

func main() {
	// Run issues execve() from inside os/exec.
	_ = exec.Command("/bin/true").Run()
}
