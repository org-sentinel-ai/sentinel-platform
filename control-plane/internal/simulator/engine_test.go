package simulator

import (
	"context"
	"testing"

	"github.com/sentinel-ai/sentinel/control-plane/internal/graph"
)

type mockGraphStore struct {
	nodes []graph.Node
	edges []graph.Edge
}

func (m *mockGraphStore) ListAll(ctx context.Context) ([]graph.Node, []graph.Edge, error) {
	return m.nodes, m.edges, nil
}

func TestRunSimulation_BlockBreaksPaths(t *testing.T) {
	store := &mockGraphStore{
		nodes: []graph.Node{
			{Service: "A"}, {Service: "B"}, {Service: "C"},
		},
		edges: []graph.Edge{
			{Src: "A", Dst: "B"},
			{Src: "B", Dst: "C"},
		},
	}

	req := SimulationRequest{
		TargetNode:    "B",
		PolicyAction:  ActionBlock,
		DurationHours: 1,
	}

	model := &HeuristicLatencyModel{MsPerHop: 5.0}
	res, err := RunSimulation(context.Background(), store, req, model)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if len(res.BrokenPaths) != 2 {
		t.Fatalf("expected 2 broken paths, got %d", len(res.BrokenPaths))
	}
	if len(res.DegradedPaths) != 0 {
		t.Fatalf("expected 0 degraded paths, got %d", len(res.DegradedPaths))
	}
	if len(res.SurvivingPaths) != 0 {
		t.Fatalf("expected 0 surviving paths, got %d", len(res.SurvivingPaths))
	}
	if len(res.AffectedNodes) != 2 {
		t.Fatalf("expected 2 affected nodes, got %d", len(res.AffectedNodes))
	}
	if res.PredictedP50LatencyMs != 0 {
		t.Fatalf("expected p50=0, got %f", res.PredictedP50LatencyMs)
	}
}

func TestRunSimulation_DegradedPath(t *testing.T) {
	store := &mockGraphStore{
		nodes: []graph.Node{
			{Service: "A"}, {Service: "B"}, {Service: "C"},
			{Service: "D"}, {Service: "E"},
		},
		edges: []graph.Edge{
			{Src: "A", Dst: "B"},
			{Src: "B", Dst: "C"},
			{Src: "A", Dst: "D"},
			{Src: "D", Dst: "E"},
			{Src: "E", Dst: "C"},
		},
	}

	req := SimulationRequest{
		TargetNode:    "B",
		PolicyAction:  ActionBlock,
		DurationHours: 1,
	}

	model := &HeuristicLatencyModel{MsPerHop: 5.0}
	res, err := RunSimulation(context.Background(), store, req, model)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if len(res.BrokenPaths) != 1 {
		t.Fatalf("expected 1 broken path, got %d", len(res.BrokenPaths))
	}
	if len(res.DegradedPaths) != 1 {
		t.Fatalf("expected 1 degraded path, got %d", len(res.DegradedPaths))
	}
	if len(res.SurvivingPaths) != 2 {
		t.Fatalf("expected 2 surviving paths, got %d", len(res.SurvivingPaths))
	}

	deg := res.DegradedPaths[0]
	if deg.To != "C" || deg.Hops != 3 || deg.OriginalHops != 2 {
		t.Fatalf("unexpected degraded path: %+v", deg)
	}

	// Latencies: surviving A->D (5ms), A->E (10ms); degraded A->C (15ms)
	// p50 = 10, p99 ≈ 14.9
	if res.PredictedP50LatencyMs != 10.0 {
		t.Fatalf("expected p50=10, got %f", res.PredictedP50LatencyMs)
	}
	if res.PredictedP99LatencyMs < 14.0 || res.PredictedP99LatencyMs > 15.0 {
		t.Fatalf("expected p99 ~15, got %f", res.PredictedP99LatencyMs)
	}
}

func TestRunSimulation_SurvivingPaths(t *testing.T) {
	store := &mockGraphStore{
		nodes: []graph.Node{
			{Service: "A"}, {Service: "B"}, {Service: "C"}, {Service: "D"},
		},
		edges: []graph.Edge{
			{Src: "A", Dst: "B"},
			{Src: "A", Dst: "C"},
			{Src: "C", Dst: "D"},
		},
	}

	req := SimulationRequest{
		TargetNode:    "B",
		PolicyAction:  ActionBlock,
		DurationHours: 1,
	}

	model := &HeuristicLatencyModel{MsPerHop: 5.0}
	res, err := RunSimulation(context.Background(), store, req, model)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if len(res.BrokenPaths) != 1 { // A->B
		t.Fatalf("expected 1 broken path, got %d", len(res.BrokenPaths))
	}
	if len(res.DegradedPaths) != 0 {
		t.Fatalf("expected 0 degraded paths, got %d", len(res.DegradedPaths))
	}
	if len(res.SurvivingPaths) != 2 { // A->C, A->D (via C)
		t.Fatalf("expected 2 surviving paths, got %d", len(res.SurvivingPaths))
	}
}
