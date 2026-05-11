package graph

import (
	"sort"
	"testing"
)

func TestBFS(t *testing.T) {
	edges := []Edge{
		{Src: "frontend", Dst: "auth", Type: "http"},
		{Src: "auth", Dst: "users", Type: "grpc"},
		{Src: "users", Dst: "billing", Type: "grpc"},
		{Src: "billing", Dst: "stripe", Type: "http"},
		{Src: "stripe", Dst: "external-bank", Type: "http"},
		{Src: "external-bank", Dst: "fed", Type: "http"}, // depth 6 from frontend
		{Src: "frontend", Dst: "cdn", Type: "http"},
		{Src: "orphan", Dst: "isolated", Type: "http"},
	}
	cases := []struct {
		name     string
		from     string
		depth    int
		want     []string
		wantSelf string
	}{
		{
			name:     "depth 1",
			from:     "frontend",
			depth:    1,
			want:     []string{"frontend", "auth", "cdn"},
			wantSelf: "frontend",
		},
		{
			name:     "depth 5 stops at external-bank",
			from:     "frontend",
			depth:    5,
			want:     []string{"frontend", "auth", "cdn", "users", "billing", "stripe", "external-bank"},
			wantSelf: "frontend",
		},
		{
			name:     "isolated node",
			from:     "orphan",
			depth:    3,
			want:     []string{"orphan", "isolated"},
			wantSelf: "orphan",
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			nodes := BFS(edges, c.from, c.depth)
			got := make([]string, 0, len(nodes))
			selfLabel := ""
			for _, n := range nodes {
				got = append(got, n.Service)
				if n.Service == c.wantSelf {
					selfLabel = n.Label
				}
			}
			sort.Strings(got)
			want := append([]string(nil), c.want...)
			sort.Strings(want)
			if len(got) != len(want) {
				t.Fatalf("BFS got %v, want %v", got, want)
			}
			for i := range got {
				if got[i] != want[i] {
					t.Fatalf("BFS got %v, want %v", got, want)
				}
			}
			if selfLabel != "compromised" {
				t.Fatalf("source node label = %q, want 'compromised'", selfLabel)
			}
		})
	}
}

func TestBFS_DepthClamp(t *testing.T) {
	edges := []Edge{{Src: "a", Dst: "b"}}
	if got := BFS(edges, "a", -5); len(got) != 2 {
		t.Fatalf("expected clamp to >=1, got %v", got)
	}
	if got := BFS(edges, "a", 99); len(got) != 2 {
		t.Fatalf("expected clamp to <=5, got %v", got)
	}
}
