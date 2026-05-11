package sir

// Index provides fast in-memory reachability and adjacency queries.
type Index struct {
	out       map[string][]Edge
	in        map[string][]Edge
	nodeKinds map[string]NodeKind
}

// NewIndex builds an adjacency index from a Graph.
func NewIndex(g *Graph) *Index {
	idx := &Index{
		out:       make(map[string][]Edge),
		in:        make(map[string][]Edge),
		nodeKinds: make(map[string]NodeKind),
	}
	for _, n := range g.Nodes {
		idx.nodeKinds[n.ID] = n.Kind
	}
	for _, e := range g.Edges {
		idx.out[e.Source] = append(idx.out[e.Source], e)
		idx.in[e.Target] = append(idx.in[e.Target], e)
	}
	return idx
}

// Reachable returns true if there is any directed path from src to tgt.
func (idx *Index) Reachable(src, tgt string) bool {
	visited := map[string]bool{}
	var dfs func(string) bool
	dfs = func(cur string) bool {
		if cur == tgt {
			return true
		}
		if visited[cur] {
			return false
		}
		visited[cur] = true
		for _, e := range idx.out[cur] {
			if dfs(e.Target) {
				return true
			}
		}
		return false
	}
	return dfs(src)
}

// Capabilities returns all CapabilityNode IDs reachable from nodeID.
func (idx *Index) Capabilities(nodeID string) []string {
	visited := map[string]bool{}
	var caps []string
	var dfs func(string)
	dfs = func(cur string) {
		if visited[cur] {
			return
		}
		visited[cur] = true
		if idx.nodeKinds[cur] == CapabilityNode {
			caps = append(caps, cur)
		}
		for _, e := range idx.out[cur] {
			dfs(e.Target)
		}
	}
	dfs(nodeID)
	return caps
}

// NodesOfKind returns every node ID with the given kind.
func (idx *Index) NodesOfKind(kind NodeKind) []string {
	var out []string
	for id, k := range idx.nodeKinds {
		if k == kind {
			out = append(out, id)
		}
	}
	return out
}
