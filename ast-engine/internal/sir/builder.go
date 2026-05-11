package sir

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/sentinel-ai/sentinel/ast-engine/internal/capabilities"
	"github.com/sentinel-ai/sentinel/ast-engine/internal/deptree"
)

// GraphBuilder constructs a Sentinel-IR property graph from a package
// source tree and optional lockfile dependency tree.
type GraphBuilder struct {
	graph      *Graph
	pkgNodeID  string
	capNodeIDs map[capabilities.Capability]string
}

// NewBuilder creates an empty GraphBuilder.
func NewBuilder() *GraphBuilder {
	return &GraphBuilder{
		graph:      &Graph{},
		capNodeIDs: map[capabilities.Capability]string{},
	}
}

// PackageNodeID returns the ID of the root PackageVersionNode after Build.
func (b *GraphBuilder) PackageNodeID() string {
	return b.pkgNodeID
}

// Build walks the source directory, creates SIR nodes/edges, and
// optionally merges a dependency tree.
func (b *GraphBuilder) Build(node deptree.Node, dir string, tree *deptree.DepTree) (*Graph, error) {
	b.graph = &Graph{}
	b.capNodeIDs = map[capabilities.Capability]string{}
	b.pkgNodeID = b.addNode(PackageVersionNode, map[string]interface{}{
		"ecosystem": string(node.Ecosystem),
		"name":      node.Name,
		"version":   node.Version,
		"key":       node.Key(),
	})

	// Walk source tree and create Source / Symbol / Capability nodes.
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil // tolerate unreadable files
		}
		if d.IsDir() {
			base := strings.ToLower(d.Name())
			switch base {
			case ".git", "node_modules", "__pycache__", "dist", "build", ".tox", ".venv", "venv":
				return filepath.SkipDir
			}
			return nil
		}
		ext := strings.ToLower(filepath.Ext(p))
		if !isInterestingExt(ext) {
			return nil
		}
		info, _ := d.Info()
		if info != nil && info.Size() > 1<<20 { // 1 MiB cap
			return nil
		}
		data, err := os.ReadFile(p)
		if err != nil {
			return nil
		}
		caps := capabilities.ScanBytes(ext, data)
		if len(caps) == 0 {
			return nil
		}
		rel, _ := filepath.Rel(dir, p)
		srcID := b.addNode(SourceNode, map[string]interface{}{
			"path": rel,
			"ext":  ext,
		})
		b.addEdge(ImportsEdge, b.pkgNodeID, srcID, nil)

		for cap, present := range caps {
			if !present {
				continue
			}
			capID, ok := b.capNodeIDs[cap]
			if !ok {
				capID = b.addNode(CapabilityNode, map[string]interface{}{
					"capability": string(cap),
				})
				b.capNodeIDs[cap] = capID
				b.addEdge(GrantedCapabilityEdge, b.pkgNodeID, capID, nil)
			}
			b.addEdge(FlowsToEdge, srcID, capID, nil)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}

	// Stub parsers for ecosystems without full AST support yet.
	switch string(node.Ecosystem) {
	case "go", "java", "rust":
		stubID := b.addNode(SymbolNode, map[string]interface{}{
			"note":      "stub parser placeholder",
			"ecosystem": string(node.Ecosystem),
		})
		b.addEdge(CallsEdge, b.pkgNodeID, stubID, nil)
	}

	// Merge lockfile dependency tree.
	if tree != nil {
		nodeMap := map[string]string{}
		for _, n := range tree.Nodes {
			id := b.addNode(PackageVersionNode, map[string]interface{}{
				"ecosystem": string(n.Ecosystem),
				"name":      n.Name,
				"version":   n.Version,
				"key":       n.Key(),
			})
			nodeMap[n.Key()] = id
		}
		for _, e := range tree.Edges {
			parentID, pok := nodeMap[e.Parent]
			childID, cok := nodeMap[e.Child]
			if pok && cok {
				b.addEdge(DependsOnEdge, parentID, childID, nil)
			}
		}
	}

	return b.graph, nil
}

func (b *GraphBuilder) addNode(kind NodeKind, props map[string]interface{}) string {
	id := hashNode(kind, props)
	for _, n := range b.graph.Nodes {
		if n.ID == id {
			return id
		}
	}
	b.graph.Nodes = append(b.graph.Nodes, Node{ID: id, Kind: kind, Properties: props})
	return id
}

func (b *GraphBuilder) addEdge(kind EdgeKind, src, tgt string, props map[string]interface{}) {
	id := hashEdge(kind, src, tgt, props)
	b.graph.Edges = append(b.graph.Edges, Edge{
		ID:         id,
		Source:     src,
		Target:     tgt,
		Kind:       kind,
		Properties: props,
	})
}

func isInterestingExt(ext string) bool {
	switch ext {
	case ".py", ".js", ".ts", ".mjs", ".cjs", ".jsx", ".tsx":
		return true
	}
	return false
}
