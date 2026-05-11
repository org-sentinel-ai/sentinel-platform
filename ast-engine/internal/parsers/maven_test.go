package parsers

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sentinel-ai/sentinel/ast-engine/internal/deptree"
)

func TestMavenPomParserFixture(t *testing.T) {
	bytes, err := os.ReadFile(filepath.Join("..", "..", "testdata", "java", "pom.xml"))
	if err != nil {
		t.Fatalf("read pom.xml fixture: %v", err)
	}
	tree, err := MavenPomParser{}.Parse(bytes)
	if err != nil {
		t.Fatalf("parse failed: %v", err)
	}
	if tree.Ecosystem != deptree.EcosystemMaven {
		t.Fatalf("expected maven ecosystem, got %q", tree.Ecosystem)
	}

	// 4 declared deps + 1 root project node.
	if len(tree.Nodes) != 5 {
		t.Fatalf("expected 5 nodes (root + 4 deps), got %d: %+v", len(tree.Nodes), tree.Nodes)
	}

	// Verify property substitution (${jackson.version} -> 2.17.2).
	var jackson *deptree.Node
	for i := range tree.Nodes {
		if tree.Nodes[i].Name == "com.fasterxml.jackson.core:jackson-databind" {
			jackson = &tree.Nodes[i]
		}
	}
	if jackson == nil {
		t.Fatalf("expected jackson-databind in node list")
	}
	if jackson.Version != "2.17.2" {
		t.Fatalf("expected jackson-databind version 2.17.2 (property-resolved), got %q", jackson.Version)
	}

	// Verify dependencyManagement fallback for commons-lang3 (no <version> in <dependency>).
	var commons *deptree.Node
	for i := range tree.Nodes {
		if tree.Nodes[i].Name == "org.apache.commons:commons-lang3" {
			commons = &tree.Nodes[i]
		}
	}
	if commons == nil {
		t.Fatalf("expected commons-lang3 in node list (resolved via dependencyManagement)")
	}
	if commons.Version != "3.14.0" {
		t.Fatalf("expected commons-lang3 version 3.14.0 from dependencyManagement, got %q", commons.Version)
	}

	// Edges: root → each declared dep (4 edges).
	if len(tree.Edges) < 1 {
		t.Fatalf("expected at least one root→dep edge, got %d", len(tree.Edges))
	}
	gotEdge := false
	for _, e := range tree.Edges {
		if strings.Contains(e.Child, "jackson-databind") {
			gotEdge = true
		}
	}
	if !gotEdge {
		t.Fatalf("expected root→jackson-databind edge")
	}
}

func TestMavenPomParserDispatch(t *testing.T) {
	bytes, err := os.ReadFile(filepath.Join("..", "..", "testdata", "java", "pom.xml"))
	if err != nil {
		t.Fatalf("read pom.xml fixture: %v", err)
	}
	tree, err := ParseByEcosystem("maven", "pom.xml", bytes)
	if err != nil {
		t.Fatalf("ecosystem dispatch failed: %v", err)
	}
	if tree.Ecosystem != deptree.EcosystemMaven {
		t.Fatalf("expected maven ecosystem, got %q", tree.Ecosystem)
	}
	tree2, err := ParseByFilename("pom.xml", bytes)
	if err != nil {
		t.Fatalf("filename dispatch failed: %v", err)
	}
	if tree2.Ecosystem != deptree.EcosystemMaven {
		t.Fatalf("expected maven ecosystem from filename, got %q", tree2.Ecosystem)
	}
}

func TestMavenPomNoVersionSkipped(t *testing.T) {
	// A dependency without a version and without dependencyManagement is unresolvable.
	content := []byte(`<?xml version="1.0"?>
<project>
  <modelVersion>4.0.0</modelVersion>
  <groupId>com.example</groupId>
  <artifactId>x</artifactId>
  <version>1.0</version>
  <dependencies>
    <dependency>
      <groupId>com.foo</groupId>
      <artifactId>bar</artifactId>
    </dependency>
    <dependency>
      <groupId>com.foo</groupId>
      <artifactId>baz</artifactId>
      <version>2.0</version>
    </dependency>
  </dependencies>
</project>`)
	tree, err := MavenPomParser{}.Parse(content)
	if err != nil {
		t.Fatalf("parse failed: %v", err)
	}
	// Root + baz only; bar is unresolvable and skipped.
	if len(tree.Nodes) != 2 {
		t.Fatalf("expected 2 nodes (root + baz), got %d: %+v", len(tree.Nodes), tree.Nodes)
	}
}
