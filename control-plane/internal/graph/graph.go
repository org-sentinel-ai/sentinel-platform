package graph

import (
	"context"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

// Node is a service vertex in the graph view.
type Node struct {
	Service string `json:"service"`
	Label   string `json:"label,omitempty"`
	Depth   int    `json:"depth,omitempty"`
}

// Edge is a directional connection between two services.
type Edge struct {
	Src         string    `json:"src"`
	Dst         string    `json:"dst"`
	Type        string    `json:"type"`
	LastSeen    time.Time `json:"last_seen"`
	CallCount24 int64     `json:"call_count_24h"`
}

// Store is a thin wrapper that owns the pgx pool reference.
type Store struct {
	pool *pgxpool.Pool
}

func NewStore(pool *pgxpool.Pool) *Store {
	return &Store{pool: pool}
}

// ListAll returns every node + edge in the topology. Nodes are inferred from
// the union of src and dst columns.
func (s *Store) ListAll(ctx context.Context) ([]Node, []Edge, error) {
	const edgesQ = `
		SELECT src_service, dst_service, edge_type, last_seen, call_count_24h
		FROM service_edges
		ORDER BY last_seen DESC
	`
	rows, err := s.pool.Query(ctx, edgesQ)
	if err != nil {
		return nil, nil, fmt.Errorf("query edges: %w", err)
	}
	defer rows.Close()

	var edges []Edge
	nodeSet := make(map[string]struct{})
	for rows.Next() {
		var e Edge
		if err := rows.Scan(&e.Src, &e.Dst, &e.Type, &e.LastSeen, &e.CallCount24); err != nil {
			return nil, nil, fmt.Errorf("scan: %w", err)
		}
		edges = append(edges, e)
		nodeSet[e.Src] = struct{}{}
		nodeSet[e.Dst] = struct{}{}
	}
	nodes := make([]Node, 0, len(nodeSet))
	for n := range nodeSet {
		nodes = append(nodes, Node{Service: n})
	}
	return nodes, edges, nil
}

// BlastRadius performs a depth-limited BFS from `from` over service_edges
// using a Postgres recursive CTE. Each node is labelled per PRD §3.2:
//
//   - "compromised"        — the source node itself
//   - "runtime-reachable"  — reached via at least one observed edge
//   - "static-only"        — not used in v1 (placeholder for future
//     static-only edges; currently every edge in service_edges is runtime).
//
// maxDepth is clamped to [1,5].
func (s *Store) BlastRadius(ctx context.Context, from string, maxDepth int) ([]Node, []Edge, error) {
	if maxDepth < 1 {
		maxDepth = 1
	}
	if maxDepth > 5 {
		maxDepth = 5
	}

	const q = `
		WITH RECURSIVE reach(service, depth) AS (
			SELECT $1::text AS service, 0 AS depth
			UNION
			SELECT e.dst_service, r.depth + 1
			FROM service_edges e
			JOIN reach r ON e.src_service = r.service
			WHERE r.depth < $2
		)
		SELECT service, MIN(depth) AS depth FROM reach GROUP BY service
	`
	rows, err := s.pool.Query(ctx, q, from, maxDepth)
	if err != nil {
		return nil, nil, fmt.Errorf("blast radius: %w", err)
	}
	defer rows.Close()

	var nodes []Node
	reached := make(map[string]struct{})
	for rows.Next() {
		var n Node
		if err := rows.Scan(&n.Service, &n.Depth); err != nil {
			return nil, nil, fmt.Errorf("scan: %w", err)
		}
		if n.Service == from {
			n.Label = "compromised"
		} else {
			n.Label = "runtime-reachable"
		}
		nodes = append(nodes, n)
		reached[n.Service] = struct{}{}
	}
	if len(nodes) == 0 {
		nodes = []Node{{Service: from, Label: "compromised"}}
		reached[from] = struct{}{}
	}

	// Pull the edges entirely contained inside the reachable set.
	const eq = `
		SELECT src_service, dst_service, edge_type, last_seen, call_count_24h
		FROM service_edges
		WHERE src_service = ANY($1) AND dst_service = ANY($2)
	`
	srcs := make([]string, 0, len(reached))
	for k := range reached {
		srcs = append(srcs, k)
	}
	erows, err := s.pool.Query(ctx, eq, srcs, srcs)
	if err != nil {
		return nodes, nil, fmt.Errorf("blast edges: %w", err)
	}
	defer erows.Close()
	var edges []Edge
	for erows.Next() {
		var e Edge
		if err := erows.Scan(&e.Src, &e.Dst, &e.Type, &e.LastSeen, &e.CallCount24); err != nil {
			return nodes, nil, fmt.Errorf("scan edge: %w", err)
		}
		edges = append(edges, e)
	}
	return nodes, edges, nil
}

// BFS is the same depth-limited traversal as BlastRadius but operates on an
// in-memory edge list. Exposed for unit tests so we don't need Postgres.
func BFS(edges []Edge, from string, maxDepth int) []Node {
	if maxDepth < 1 {
		maxDepth = 1
	}
	if maxDepth > 5 {
		maxDepth = 5
	}
	adj := make(map[string][]string)
	for _, e := range edges {
		adj[e.Src] = append(adj[e.Src], e.Dst)
	}
	type qe struct {
		svc   string
		depth int
	}
	queue := []qe{{from, 0}}
	visited := map[string]int{from: 0}
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		if cur.depth >= maxDepth {
			continue
		}
		for _, n := range adj[cur.svc] {
			if _, seen := visited[n]; seen {
				continue
			}
			visited[n] = cur.depth + 1
			queue = append(queue, qe{n, cur.depth + 1})
		}
	}
	out := make([]Node, 0, len(visited))
	for svc, d := range visited {
		label := "runtime-reachable"
		if svc == from {
			label = "compromised"
		}
		out = append(out, Node{Service: svc, Depth: d, Label: label})
	}
	return out
}
