package parsers

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sentinel-ai/sentinel/ast-engine/internal/deptree"
)

func TestGoModParserInline(t *testing.T) {
	content := []byte(`module example.com/myapp

go 1.23

require (
	github.com/foo/bar v1.2.3
	golang.org/x/sync v0.10.0 // indirect
)

require github.com/baz/qux v0.1.0
`)
	tree, err := GoModParser{}.Parse(content)
	if err != nil {
		t.Fatalf("parse failed: %v", err)
	}
	if tree.Ecosystem != deptree.EcosystemGoMod {
		t.Fatalf("expected gomod ecosystem, got %q", tree.Ecosystem)
	}

	// Expect 4 nodes: 3 requires + root module synth node.
	if len(tree.Nodes) != 4 {
		t.Fatalf("expected 4 nodes (root + 3 requires), got %d: %+v", len(tree.Nodes), tree.Nodes)
	}

	var indirect *deptree.Node
	for i := range tree.Nodes {
		if tree.Nodes[i].Name == "golang.org/x/sync" {
			indirect = &tree.Nodes[i]
		}
	}
	if indirect == nil {
		t.Fatalf("expected golang.org/x/sync in node list")
	}
	if indirect.Direct {
		t.Fatalf("expected golang.org/x/sync to be marked indirect (Direct=false)")
	}

	// Edges: root → direct deps only (foo/bar and baz/qux), not the indirect sync.
	if len(tree.Edges) != 2 {
		t.Fatalf("expected 2 edges (root → direct), got %d: %+v", len(tree.Edges), tree.Edges)
	}
	for _, e := range tree.Edges {
		if strings.Contains(e.Child, "golang.org/x/sync") {
			t.Fatalf("indirect dep should not have an edge from root: %+v", e)
		}
	}
}

func TestGoModParserFixture(t *testing.T) {
	modBytes, err := os.ReadFile(filepath.Join("..", "..", "testdata", "go", "go.mod"))
	if err != nil {
		t.Fatalf("read go.mod fixture: %v", err)
	}
	sumBytes, err := os.ReadFile(filepath.Join("..", "..", "testdata", "go", "go.sum"))
	if err != nil {
		t.Fatalf("read go.sum fixture: %v", err)
	}

	tree, err := GoModParser{}.ParseWithSum(modBytes, sumBytes)
	if err != nil {
		t.Fatalf("parse failed: %v", err)
	}
	if tree.Ecosystem != deptree.EcosystemGoMod {
		t.Fatalf("expected gomod ecosystem, got %q", tree.Ecosystem)
	}

	// 5 require nodes + 1 synth root.
	if len(tree.Nodes) != 6 {
		t.Fatalf("expected 6 nodes (root + 5 requires), got %d: %+v", len(tree.Nodes), tree.Nodes)
	}

	// Verify go.sum hash got merged in for at least one node.
	var gin *deptree.Node
	for i := range tree.Nodes {
		if tree.Nodes[i].Name == "github.com/gin-gonic/gin" {
			gin = &tree.Nodes[i]
		}
	}
	if gin == nil {
		t.Fatalf("expected gin in node list")
	}
	if !strings.HasPrefix(gin.IntegrityHash, "h1:") {
		t.Fatalf("expected h1: integrity hash for gin from go.sum, got %q", gin.IntegrityHash)
	}

	// Ensure at least one root → direct-dep edge exists.
	if len(tree.Edges) == 0 {
		t.Fatalf("expected at least one root→direct-dep edge, got 0")
	}
}

func TestGoSumParser(t *testing.T) {
	sumBytes, err := os.ReadFile(filepath.Join("..", "..", "testdata", "go", "go.sum"))
	if err != nil {
		t.Fatalf("read go.sum fixture: %v", err)
	}
	tree, err := GoSumParser{}.Parse(sumBytes)
	if err != nil {
		t.Fatalf("parse failed: %v", err)
	}
	if len(tree.Nodes) != 5 {
		t.Fatalf("expected 5 nodes from go.sum, got %d: %+v", len(tree.Nodes), tree.Nodes)
	}
}

func TestGoModDispatchByFilename(t *testing.T) {
	content := []byte("module example.com/x\n\ngo 1.23\n\nrequire example.com/y v0.1.0\n")
	tree, err := ParseByFilename("path/to/go.mod", content)
	if err != nil {
		t.Fatalf("dispatch failed: %v", err)
	}
	if tree.Ecosystem != deptree.EcosystemGoMod {
		t.Fatalf("expected gomod ecosystem from filename dispatch, got %q", tree.Ecosystem)
	}
}

func TestGoModDispatchByEcosystem(t *testing.T) {
	content := []byte("module example.com/x\n\ngo 1.23\n\nrequire example.com/y v0.1.0\n")
	tree, err := ParseByEcosystem("gomod", "go.mod", content)
	if err != nil {
		t.Fatalf("dispatch failed: %v", err)
	}
	if tree.Ecosystem != deptree.EcosystemGoMod {
		t.Fatalf("expected gomod ecosystem from ecosystem dispatch, got %q", tree.Ecosystem)
	}
}
