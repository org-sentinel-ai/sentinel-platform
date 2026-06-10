package capabilities

import (
	"strings"
	"testing"
)

func TestSyscallsForCapability(t *testing.T) {
	if got := SyscallsForCapability(NetworkEgress); len(got) == 0 || got[0] != "connect" {
		t.Fatalf("NetworkEgress: want connect first, got %v", got)
	}
	if got := SyscallsForCapability(ProcessSpawn); len(got) == 0 || got[0] != "execve" {
		t.Fatalf("ProcessSpawn: want execve first, got %v", got)
	}
	if got := SyscallsForCapability(Capability("UNKNOWN")); got != nil {
		t.Fatalf("unknown capability: want nil, got %v", got)
	}
}

func TestDriftSeverity(t *testing.T) {
	high := []Capability{NetworkEgress, ProcessSpawn, DynamicEval}
	for _, c := range high {
		if DriftSeverity(c) != "HIGH" {
			t.Errorf("%s: want HIGH", c)
		}
	}
	med := []Capability{FileWrite, CryptoPrimitive, EnvRead}
	for _, c := range med {
		if DriftSeverity(c) != "MEDIUM" {
			t.Errorf("%s: want MEDIUM", c)
		}
	}
}

func TestRuntimeLinkage(t *testing.T) {
	got := RuntimeLinkage(NetworkEgress)
	for _, want := range []string{"NETWORK_EGRESS", "connect", "BPF LSM"} {
		if !strings.Contains(got, want) {
			t.Errorf("linkage %q missing %q", got, want)
		}
	}
	if RuntimeLinkage(Capability("UNKNOWN")) != "" {
		t.Error("unknown capability should have empty linkage")
	}
}
