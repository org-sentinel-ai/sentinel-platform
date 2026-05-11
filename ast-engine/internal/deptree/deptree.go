// Package deptree defines the normalized dependency-tree data model
// emitted by every parser in the ast-engine.
package deptree

import (
	"fmt"
	"sort"
)

// Ecosystem identifies which package registry a node belongs to.
type Ecosystem string

const (
	EcosystemPyPI  Ecosystem = "pypi"
	EcosystemNPM   Ecosystem = "npm"
	EcosystemGoMod Ecosystem = "gomod"
	EcosystemMaven Ecosystem = "maven"
	EcosystemCargo Ecosystem = "cargo"
)

// Node is a single resolved package in a dependency tree.
type Node struct {
	Ecosystem     Ecosystem `json:"ecosystem"`
	Name          string    `json:"name"`
	Version       string    `json:"version"`
	ResolvedURL   string    `json:"resolved_url,omitempty"`
	IntegrityHash string    `json:"integrity_hash,omitempty"`
	// Direct indicates this is a top-level (manifest-declared) dependency.
	Direct bool `json:"direct"`
}

// Key returns a canonical identifier for the node useful for caching.
func (n Node) Key() string {
	return fmt.Sprintf("%s:%s:%s", n.Ecosystem, n.Name, n.Version)
}

// Edge is a transitive dependency relationship (parent depends on child).
type Edge struct {
	Parent string `json:"parent"` // Node.Key()
	Child  string `json:"child"`  // Node.Key()
}

// DepTree is the normalized output of any lockfile parser.
type DepTree struct {
	Ecosystem Ecosystem `json:"ecosystem"`
	Nodes     []Node    `json:"nodes"`
	Edges     []Edge    `json:"edges"`
}

// AddNode adds n if it is not already present, returning the canonical
// pointer so subsequent edges can reference it deterministically.
func (t *DepTree) AddNode(n Node) {
	for _, existing := range t.Nodes {
		if existing.Key() == n.Key() {
			return
		}
	}
	t.Nodes = append(t.Nodes, n)
}

// Sort canonicalises Nodes + Edges for stable comparison in tests.
func (t *DepTree) Sort() {
	sort.SliceStable(t.Nodes, func(i, j int) bool {
		return t.Nodes[i].Key() < t.Nodes[j].Key()
	})
	sort.SliceStable(t.Edges, func(i, j int) bool {
		if t.Edges[i].Parent != t.Edges[j].Parent {
			return t.Edges[i].Parent < t.Edges[j].Parent
		}
		return t.Edges[i].Child < t.Edges[j].Child
	})
}
