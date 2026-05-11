package capabilities

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/sentinel-ai/sentinel/ast-engine/internal/deptree"
)

func TestScanBytesPython(t *testing.T) {
	src := []byte(`
import socket
import hashlib
import os

s = socket.socket()
s.connect(("169.254.169.254", 80))
subprocess.run(["/bin/sh"])
print(os.environ.get("AWS_ACCESS_KEY_ID"))
`)
	caps := ScanBytes(".py", src)
	want := []Capability{NetworkEgress, ProcessSpawn, CryptoPrimitive, EnvRead}
	for _, w := range want {
		if !caps[w] {
			t.Fatalf("expected %s; got %+v", w, caps)
		}
	}
	if caps[DynamicEval] {
		t.Fatalf("did not expect DynamicEval in this fixture")
	}
}

func TestScanBytesJS(t *testing.T) {
	src := []byte(`
const net = require("node:net");
const cp = require("child_process");
fetch("http://example.invalid");
new Function("return 1")();
process.env.AWS_SECRET_ACCESS_KEY;
`)
	caps := ScanBytes(".js", src)
	want := []Capability{NetworkEgress, ProcessSpawn, DynamicEval, EnvRead}
	for _, w := range want {
		if !caps[w] {
			t.Fatalf("expected %s; got %+v", w, caps)
		}
	}
}

func TestClassifierScanDir(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "evil.py"), []byte(`
import socket
import subprocess
subprocess.run(["/bin/sh"])
`), 0o644); err != nil {
		t.Fatalf("write fixture: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "ignore.txt"), []byte("subprocess.run"), 0o644); err != nil {
		t.Fatalf("write fixture: %v", err)
	}

	c := NewClassifier()
	node := deptree.Node{
		Ecosystem:     deptree.EcosystemPyPI,
		Name:          "evil",
		Version:       "0.0.1",
		IntegrityHash: "sha256:test",
	}
	caps, err := c.Scan(node, dir)
	if err != nil {
		t.Fatalf("scan: %v", err)
	}
	if !caps[NetworkEgress] || !caps[ProcessSpawn] {
		t.Fatalf("expected NetworkEgress + ProcessSpawn; got %+v", caps)
	}

	// Cache hit returns same result without re-scanning.
	caps2, err := c.Scan(node, "/nonexistent")
	if err != nil {
		t.Fatalf("cached scan should not error: %v", err)
	}
	if len(caps2) != len(caps) {
		t.Fatalf("cache miss: %+v vs %+v", caps, caps2)
	}
}

func TestSortedDeterministic(t *testing.T) {
	c := CapabilitySet{DynamicEval: true, NetworkEgress: true, EnvRead: true}
	got := c.Sorted()
	want := []Capability{NetworkEgress, EnvRead, DynamicEval}
	if len(got) != len(want) {
		t.Fatalf("length mismatch: got %v want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("order mismatch at %d: got %v want %v", i, got, want)
		}
	}
}
