package capabilities

import "strings"

// runtimeSyscalls maps each static capability to the kernel syscalls the
// Sentinel runtime agent attributes back to the originating package and can
// kill via BPF LSM (or the bpf_send_signal SIGKILL fallback).
//
// This map is the link between a shift-left finding and runtime enforcement:
// a pre-install scanner that owns only the package half cannot state which
// syscall the capability becomes, and a runtime sensor that owns only the
// syscall half cannot state which package caused it. Sentinel owns both, so
// `sentinel scan` can tell a developer, at PR time, exactly what the runtime
// agent will block in production.
var runtimeSyscalls = map[Capability][]string{
	NetworkEgress:   {"connect", "sendto", "sendmsg"},
	FileWrite:       {"openat", "write", "rename"},
	ProcessSpawn:    {"execve", "execveat", "clone"},
	CryptoPrimitive: {"getrandom"},
	EnvRead:         {"openat"}, // /proc/self/environ
	DynamicEval:     {"mmap", "mprotect"}, // W^X flip for JIT'd payloads
}

// highRiskRuntime are the capabilities whose runtime appearance is, on its
// own, a strong compromise signal — the event-stream / solana-web3.js shape.
// Drift that ADDS one of these gates a CI scan at HIGH.
var highRiskRuntime = map[Capability]bool{
	NetworkEgress: true,
	ProcessSpawn:  true,
	DynamicEval:   true,
}

// SyscallsForCapability returns the kernel syscalls the runtime agent maps a
// capability to. Returns nil for capabilities with no runtime mapping.
func SyscallsForCapability(c Capability) []string {
	return runtimeSyscalls[c]
}

// DriftSeverity returns the scan severity for a capability newly added
// between two package versions. Adding egress / spawn / eval is the
// supply-chain-attack shape and gates (HIGH); other additions are MEDIUM.
func DriftSeverity(c Capability) string {
	if highRiskRuntime[c] {
		return "HIGH"
	}
	return "MEDIUM"
}

// RuntimeLinkage renders a human-readable line tying a static capability to
// the runtime enforcement that will fire on it, or "" when the capability has
// no syscall mapping. Example:
//
//	NETWORK_EGRESS → runtime syscalls connect/sendto/sendmsg (package-attributed, killable via BPF LSM)
func RuntimeLinkage(c Capability) string {
	syscalls := runtimeSyscalls[c]
	if len(syscalls) == 0 {
		return ""
	}
	return string(c) + " → runtime syscalls " + strings.Join(syscalls, "/") +
		" (package-attributed, killable via BPF LSM)"
}
