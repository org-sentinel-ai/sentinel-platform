package sir

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/sentinel-ai/sentinel/ast-engine/internal/deptree"
)

func TestBuildCreatesNodesAndEdges(t *testing.T) {
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "net.py"), []byte("import socket\n"), 0o644)

	node := deptree.Node{Ecosystem: deptree.EcosystemPyPI, Name: "test", Version: "1.0.0"}
	b := NewBuilder()
	g, err := b.Build(node, dir, nil)
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	if len(g.Nodes) == 0 {
		t.Fatal("expected nodes")
	}
	if len(g.Edges) == 0 {
		t.Fatal("expected edges")
	}

	idx := NewIndex(g)
	caps := idx.Capabilities(b.PackageNodeID())
	if len(caps) == 0 {
		t.Fatal("expected capabilities reachable from package")
	}
}

func TestBuildWithDepTree(t *testing.T) {
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "main.py"), []byte("import os\n"), 0o644)

	node := deptree.Node{Ecosystem: deptree.EcosystemPyPI, Name: "root", Version: "1.0.0"}
	tree := &deptree.DepTree{
		Ecosystem: deptree.EcosystemPyPI,
		Nodes: []deptree.Node{
			{Ecosystem: deptree.EcosystemPyPI, Name: "root", Version: "1.0.0"},
			{Ecosystem: deptree.EcosystemPyPI, Name: "child", Version: "2.0.0"},
		},
		Edges: []deptree.Edge{
			{Parent: "pypi:root:1.0.0", Child: "pypi:child:2.0.0"},
		},
	}

	b := NewBuilder()
	g, err := b.Build(node, dir, tree)
	if err != nil {
		t.Fatalf("build: %v", err)
	}

	var depCount int
	for _, e := range g.Edges {
		if e.Kind == DependsOnEdge {
			depCount++
		}
	}
	if depCount == 0 {
		t.Fatal("expected dependency edges")
	}
}

func TestBuildStubParser(t *testing.T) {
	dir := t.TempDir()
	node := deptree.Node{Ecosystem: deptree.Ecosystem("go"), Name: "gopkg", Version: "1.0.0"}
	b := NewBuilder()
	g, err := b.Build(node, dir, nil)
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	var stubFound bool
	for _, n := range g.Nodes {
		if n.Kind == SymbolNode {
			stubFound = true
			break
		}
	}
	if !stubFound {
		t.Fatal("expected stub SymbolNode for Go")
	}
}

// TestBuildPolyglotCapabilities verifies that gomod/maven/cargo source
// trees now populate Capability nodes + granted-capability edges like
// PyPI/NPM (rather than only the legacy stub SymbolNode).
func TestBuildPolyglotCapabilities(t *testing.T) {
	cases := []struct {
		eco  deptree.Ecosystem
		file string
		src  string
	}{
		{deptree.EcosystemGoMod, "main.go", "package p\nimport \"net/http\"\nfunc f(){ http.Get(\"x\") }"},
		{deptree.EcosystemMaven, "Main.java", "import java.net.http.HttpClient;\nclass C { HttpClient c; }"},
		{deptree.EcosystemCargo, "lib.rs", "use std::net::TcpStream;\nfn f(){}"},
	}
	for _, tc := range cases {
		t.Run(string(tc.eco), func(t *testing.T) {
			dir := t.TempDir()
			_ = os.WriteFile(filepath.Join(dir, tc.file), []byte(tc.src), 0o644)

			node := deptree.Node{Ecosystem: tc.eco, Name: "pkg", Version: "1.0.0"}
			b := NewBuilder()
			g, err := b.Build(node, dir, nil)
			if err != nil {
				t.Fatalf("build: %v", err)
			}
			idx := NewIndex(g)
			caps := idx.Capabilities(b.PackageNodeID())
			if len(caps) == 0 {
				t.Fatalf("%s: expected capabilities reachable from package", tc.eco)
			}
			var granted int
			for _, e := range g.Edges {
				if e.Kind == GrantedCapabilityEdge {
					granted++
				}
			}
			if granted == 0 {
				t.Fatalf("%s: expected granted-capability edges", tc.eco)
			}
		})
	}
}

func TestIndexReachable(t *testing.T) {
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "a.py"), []byte("import socket\n"), 0o644)

	node := deptree.Node{Ecosystem: deptree.EcosystemPyPI, Name: "pkg", Version: "1.0.0"}
	b := NewBuilder()
	g, _ := b.Build(node, dir, nil)
	idx := NewIndex(g)

	pkgID := b.PackageNodeID()
	capIDs := idx.Capabilities(pkgID)
	if len(capIDs) == 0 {
		t.Fatal("expected capabilities")
	}
	if !idx.Reachable(pkgID, capIDs[0]) {
		t.Fatal("expected package to reach capability")
	}
}

func TestIndexNodesOfKind(t *testing.T) {
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "a.py"), []byte("import socket\n"), 0o644)

	node := deptree.Node{Ecosystem: deptree.EcosystemPyPI, Name: "pkg", Version: "1.0.0"}
	b := NewBuilder()
	g, _ := b.Build(node, dir, nil)
	idx := NewIndex(g)

	sources := idx.NodesOfKind(SourceNode)
	if len(sources) == 0 {
		t.Fatal("expected source nodes")
	}
	caps := idx.NodesOfKind(CapabilityNode)
	if len(caps) == 0 {
		t.Fatal("expected capability nodes")
	}
}
