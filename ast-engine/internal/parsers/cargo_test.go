package parsers

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sentinel-ai/sentinel/ast-engine/internal/deptree"
)

func TestCargoLockParserFixture(t *testing.T) {
	bytes, err := os.ReadFile(filepath.Join("..", "..", "testdata", "rust", "Cargo.lock"))
	if err != nil {
		t.Fatalf("read Cargo.lock fixture: %v", err)
	}
	tree, err := CargoLockParser{}.Parse(bytes)
	if err != nil {
		t.Fatalf("parse failed: %v", err)
	}
	if tree.Ecosystem != deptree.EcosystemCargo {
		t.Fatalf("expected cargo ecosystem, got %q", tree.Ecosystem)
	}

	if len(tree.Nodes) != 5 {
		t.Fatalf("expected 5 nodes, got %d: %+v", len(tree.Nodes), tree.Nodes)
	}

	// Verify checksum captured.
	var serde *deptree.Node
	for i := range tree.Nodes {
		if tree.Nodes[i].Name == "serde" {
			serde = &tree.Nodes[i]
		}
	}
	if serde == nil {
		t.Fatalf("expected serde in node list")
	}
	if serde.Version != "1.0.197" {
		t.Fatalf("expected serde 1.0.197, got %q", serde.Version)
	}
	if serde.IntegrityHash == "" {
		t.Fatalf("expected checksum on serde node")
	}
	if !strings.HasPrefix(serde.ResolvedURL, "registry+") {
		t.Fatalf("expected registry source on serde, got %q", serde.ResolvedURL)
	}

	// Edges:
	//   myapp -> serde, myapp -> tokio (bare-name resolution, unique versions)
	//   serde -> serde_derive (fully qualified)
	if len(tree.Edges) < 3 {
		t.Fatalf("expected at least 3 edges, got %d: %+v", len(tree.Edges), tree.Edges)
	}
	var sawSerdeDerive, sawMyappSerde bool
	for _, e := range tree.Edges {
		if strings.Contains(e.Parent, "serde:1.0.197") && strings.Contains(e.Child, "serde_derive") {
			sawSerdeDerive = true
		}
		if strings.Contains(e.Parent, "myapp:0.1.0") && strings.Contains(e.Child, "serde:1.0.197") {
			sawMyappSerde = true
		}
	}
	if !sawSerdeDerive {
		t.Fatalf("expected serde → serde_derive edge (fully-qualified dep string)")
	}
	if !sawMyappSerde {
		t.Fatalf("expected myapp → serde edge (bare-name resolution)")
	}
}

func TestCargoLockParserDispatch(t *testing.T) {
	bytes, err := os.ReadFile(filepath.Join("..", "..", "testdata", "rust", "Cargo.lock"))
	if err != nil {
		t.Fatalf("read Cargo.lock fixture: %v", err)
	}
	tree, err := ParseByFilename("Cargo.lock", bytes)
	if err != nil {
		t.Fatalf("filename dispatch failed: %v", err)
	}
	if tree.Ecosystem != deptree.EcosystemCargo {
		t.Fatalf("expected cargo ecosystem, got %q", tree.Ecosystem)
	}
	tree2, err := ParseByEcosystem("cargo", "Cargo.lock", bytes)
	if err != nil {
		t.Fatalf("ecosystem dispatch failed: %v", err)
	}
	if tree2.Ecosystem != deptree.EcosystemCargo {
		t.Fatalf("expected cargo ecosystem from ecosystem dispatch, got %q", tree2.Ecosystem)
	}
}

func TestCargoSplitDep(t *testing.T) {
	cases := []struct {
		in          string
		wantName    string
		wantVersion string
	}{
		{"serde", "serde", ""},
		{"serde 1.0.197", "serde", "1.0.197"},
		{"serde 1.0.197 (registry+https://example/)", "serde", "1.0.197"},
		{"", "", ""},
	}
	for _, c := range cases {
		n, v := splitCargoDep(c.in)
		if n != c.wantName || v != c.wantVersion {
			t.Fatalf("splitCargoDep(%q) = (%q,%q), want (%q,%q)", c.in, n, v, c.wantName, c.wantVersion)
		}
	}
}
