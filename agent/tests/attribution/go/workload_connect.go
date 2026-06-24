// Synthetic Go attribution workload: outbound TCP connect from a
// third-party module.
//
// This workload makes ONE known syscall — a connect(2) (agent
// `tcp_connect` event).  The agent walks the goroutine stack, resolves
// the topmost userspace IP captured at the syscall to a symbol via the
// Go perf-map / ELF `.gopclntab` symbol table, and
// `golang::extract_go_package()` returns everything before the final
// dot of the fully-qualified symbol as the package import path.
//
// We use github.com/miekg/dns: its (*Client).Dial issues connect()
// directly from within the miekg/dns package, so the captured frame's
// symbol is `github.com/miekg/dns.(*Client).Dial` and the syscall is
// attributed to `github.com/miekg/dns`.
//
// Destination is RFC 5737 TEST-NET-1; the dial fails fast but the
// connect() syscall has already fired and been attributed.
//
// Built reproducibly by the CI launcher with
//   go build -trimpath -o workload_connect ./workload_connect.go
// `file_name` in the ground truth is the resulting binary path because
// the Go resolver reports `frame.binary_path` (see agent/src/lib.rs).
//
//go:build ignore

package main

import (
	"time"

	"github.com/miekg/dns"
)

func main() {
	c := &dns.Client{Timeout: time.Millisecond}
	// Dial issues connect() from inside github.com/miekg/dns.
	conn, err := c.Dial("192.0.2.10:53")
	if err == nil && conn != nil {
		_ = conn.Close()
	}
}
