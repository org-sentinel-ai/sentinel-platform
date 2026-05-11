package simulator

import (
	"context"
	"fmt"
	"math"
	"sort"
	"time"

	"github.com/sentinel-ai/sentinel/control-plane/internal/graph"
)

// PolicyAction is the hypothetical action applied to a target node.
type PolicyAction string

const (
	ActionBlock      PolicyAction = "BLOCK"
	ActionQuarantine PolicyAction = "QUARANTINE"
	ActionIsolate    PolicyAction = "ISOLATE"
)

// SimulationRequest describes a what-if scenario.
type SimulationRequest struct {
	TargetNode    string       `json:"target_node"`
	PolicyAction  PolicyAction `json:"policy_action"`
	DurationHours int          `json:"duration_hours"`
}

// Path is a route from a source service to a destination service.
type Path struct {
	From         string   `json:"from"`
	To           string   `json:"to"`
	Hops         int      `json:"hops"`
	OriginalHops int      `json:"original_hops,omitempty"`
	Nodes        []string `json:"nodes"`
}

// SimulationResult is the output of a what-if simulation.
type SimulationResult struct {
	BrokenPaths           []Path       `json:"broken_paths"`
	DegradedPaths         []Path       `json:"degraded_paths"`
	SurvivingPaths        []Path       `json:"surviving_paths"`
	AffectedNodes         []graph.Node `json:"affected_nodes"`
	PredictedP50LatencyMs float64      `json:"predicted_p50_latency_ms"`
	PredictedP99LatencyMs float64      `json:"predicted_p99_latency_ms"`
}

// LatencyModel predicts latency from path characteristics.
// The default heuristic uses hops; future implementations may use ML.
type LatencyModel interface {
	PredictLatency(hops int) float64
}

// HeuristicLatencyModel adds a fixed penalty per hop.
type HeuristicLatencyModel struct {
	MsPerHop float64
}

// PredictLatency returns latency = hops * msPerHop.
func (h *HeuristicLatencyModel) PredictLatency(hops int) float64 {
	return float64(hops) * h.MsPerHop
}

// GraphProvider abstracts the graph store for testability.
type GraphProvider interface {
	ListAll(ctx context.Context) ([]graph.Node, []graph.Edge, error)
}

// Engine runs what-if simulations and caches results.
type Engine struct {
	cache *Cache
	model LatencyModel
}

// NewEngine creates a simulator with the default heuristic model.
func NewEngine() *Engine {
	return &Engine{
		cache: NewCache(1000, time.Hour),
		model: &HeuristicLatencyModel{MsPerHop: 5.0},
	}
}

// Cache exposes the underlying result cache.
func (e *Engine) Cache() *Cache {
	return e.cache
}

// Simulate executes a what-if scenario against the live graph.
func (e *Engine) Simulate(ctx context.Context, store GraphProvider, req SimulationRequest) (*SimulationResult, error) {
	return RunSimulation(ctx, store, req, e.model)
}

// RunSimulation fetches the graph, applies the hypothetical policy, and analyses impact.
func RunSimulation(ctx context.Context, store GraphProvider, req SimulationRequest, model LatencyModel) (*SimulationResult, error) {
	if req.TargetNode == "" {
		return nil, fmt.Errorf("target_node is required")
	}
	switch req.PolicyAction {
	case ActionBlock, ActionQuarantine, ActionIsolate:
		// valid
	default:
		return nil, fmt.Errorf("invalid policy_action: %s", req.PolicyAction)
	}
	if req.DurationHours <= 0 {
		req.DurationHours = 1
	}

	nodes, edges, err := store.ListAll(ctx)
	if err != nil {
		return nil, fmt.Errorf("fetch graph: %w", err)
	}

	// Build node lookup.
	nodeSet := make(map[string]graph.Node, len(nodes))
	for _, n := range nodes {
		nodeSet[n.Service] = n
	}

	// Identify roots (nodes with no incoming edges).
	incoming := make(map[string]int, len(nodes))
	for _, e := range edges {
		incoming[e.Dst]++
	}
	roots := make([]string, 0, len(nodes))
	for _, n := range nodes {
		if incoming[n.Service] == 0 {
			roots = append(roots, n.Service)
		}
	}

	// Original shortest paths from every root.
	origPaths := make(map[string]Path)
	for _, r := range roots {
		for k, p := range bfsAllPaths(edges, r) {
			origPaths[k] = p
		}
	}

	// Apply hypothetical policy: remove all edges touching the target node.
	var simEdges []graph.Edge
	for _, e := range edges {
		if e.Src == req.TargetNode || e.Dst == req.TargetNode {
			continue
		}
		simEdges = append(simEdges, e)
	}

	// Simulated shortest paths from every root.
	simPaths := make(map[string]Path)
	for _, r := range roots {
		for k, p := range bfsAllPaths(simEdges, r) {
			simPaths[k] = p
		}
	}

	var broken, degraded, surviving []Path
	affectedSet := make(map[string]graph.Node)

	for key, orig := range origPaths {
		sim, ok := simPaths[key]
		if !ok {
			broken = append(broken, orig)
			if n, ok := nodeSet[orig.To]; ok {
				affectedSet[orig.To] = n
			} else {
				affectedSet[orig.To] = graph.Node{Service: orig.To}
			}
			continue
		}
		if sim.Hops > orig.Hops {
			sim.OriginalHops = orig.Hops
			degraded = append(degraded, sim)
			if n, ok := nodeSet[sim.To]; ok {
				affectedSet[sim.To] = n
			} else {
				affectedSet[sim.To] = graph.Node{Service: sim.To}
			}
		} else {
			surviving = append(surviving, sim)
		}
	}

	// The target node itself is always affected.
	if n, ok := nodeSet[req.TargetNode]; ok {
		affectedSet[req.TargetNode] = n
	} else {
		affectedSet[req.TargetNode] = graph.Node{Service: req.TargetNode}
	}

	affected := make([]graph.Node, 0, len(affectedSet))
	for _, n := range affectedSet {
		affected = append(affected, n)
	}

	// Predict latencies for surviving + degraded paths.
	latencies := make([]float64, 0, len(surviving)+len(degraded))
	for _, p := range surviving {
		latencies = append(latencies, model.PredictLatency(p.Hops))
	}
	for _, p := range degraded {
		latencies = append(latencies, model.PredictLatency(p.Hops))
	}

	var p50, p99 float64
	if len(latencies) > 0 {
		sort.Float64s(latencies)
		p50 = percentile(latencies, 0.5)
		p99 = percentile(latencies, 0.99)
	}

	return &SimulationResult{
		BrokenPaths:           broken,
		DegradedPaths:         degraded,
		SurvivingPaths:        surviving,
		AffectedNodes:         affected,
		PredictedP50LatencyMs: p50,
		PredictedP99LatencyMs: p99,
	}, nil
}

// bfsAllPaths returns the shortest path from `from` to every reachable node.
func bfsAllPaths(edges []graph.Edge, from string) map[string]Path {
	adj := make(map[string][]string)
	for _, e := range edges {
		adj[e.Src] = append(adj[e.Src], e.Dst)
	}

	queue := []string{from}
	parents := map[string]string{from: ""}

	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		for _, nxt := range adj[cur] {
			if _, seen := parents[nxt]; seen {
				continue
			}
			parents[nxt] = cur
			queue = append(queue, nxt)
		}
	}

	paths := make(map[string]Path)
	for nxt := range parents {
		if nxt == from {
			continue
		}
		nodes := make([]string, 0, len(parents))
		cur := nxt
		for cur != "" {
			nodes = append([]string{cur}, nodes...)
			cur = parents[cur]
		}
		paths[pathKey(from, nxt)] = Path{
			From:  from,
			To:    nxt,
			Hops:  len(nodes) - 1,
			Nodes: nodes,
		}
	}
	return paths
}

func pathKey(from, to string) string {
	return from + "->" + to
}

func percentile(sorted []float64, p float64) float64 {
	if len(sorted) == 0 {
		return 0
	}
	idx := p * float64(len(sorted)-1)
	lower := int(math.Floor(idx))
	upper := int(math.Ceil(idx))
	if lower == upper {
		return sorted[lower]
	}
	frac := idx - float64(lower)
	return sorted[lower]*(1-frac) + sorted[upper]*frac
}
