// Package sir implements the Sentinel-IR (SIR) property graph model.
// Nodes and edges are fully serialisable and can be reconstructed from
// any supported language AST or lockfile.
package sir

// NodeKind classifies vertices in the property graph.
type NodeKind string

const (
	SymbolNode         NodeKind = "Symbol"
	CallSiteNode       NodeKind = "CallSite"
	SinkNode           NodeKind = "Sink"
	SourceNode         NodeKind = "Source"
	PackageVersionNode NodeKind = "PackageVersion"
	CapabilityNode     NodeKind = "Capability"
)

// EdgeKind classifies relationships between nodes.
type EdgeKind string

const (
	CallsEdge             EdgeKind = "calls"
	ImportsEdge           EdgeKind = "imports"
	FlowsToEdge           EdgeKind = "flows-to"
	GrantedCapabilityEdge EdgeKind = "granted-capability"
	DependsOnEdge         EdgeKind = "transitively-depends-on"
)

// Node is a single vertex in the SIR graph.
type Node struct {
	ID         string                 `json:"id"`
	Kind       NodeKind               `json:"kind"`
	Properties map[string]interface{} `json:"properties,omitempty"`
}

// Edge is a directed relationship between two nodes.
type Edge struct {
	ID         string                 `json:"id"`
	Source     string                 `json:"source"`
	Target     string                 `json:"target"`
	Kind       EdgeKind               `json:"kind"`
	Properties map[string]interface{} `json:"properties,omitempty"`
}

// Graph is the top-level SIR container.
type Graph struct {
	Nodes []Node `json:"nodes"`
	Edges []Edge `json:"edges"`
}
