package typosquat

import (
	"testing"

	"github.com/sentinel-ai/sentinel/ast-engine/internal/deptree"
)

func TestSuggestPypi(t *testing.T) {
	got := Suggest("pypi", "pyymal", 3)
	if len(got) == 0 {
		t.Fatalf("expected at least one suggestion for pyymal")
	}
	foundYaml := false
	for _, s := range got {
		if s.Name == "pyyaml" {
			foundYaml = true
		}
	}
	if !foundYaml {
		t.Fatalf("expected pyyaml among suggestions, got %+v", got)
	}
}

func TestSuggestNpm(t *testing.T) {
	got := Suggest("npm", "expres", 1)
	if len(got) == 0 || got[0].Name != "express" {
		t.Fatalf("expected express, got %+v", got)
	}
}

func TestSuggestExactMatchReturnsNothing(t *testing.T) {
	got := Suggest("pypi", "requests", 3)
	if len(got) != 0 {
		t.Fatalf("exact match should return no suggestions, got %+v", got)
	}
}

func TestSuggestUnknownEcosystem(t *testing.T) {
	if got := Suggest("rubygems", "nokogiri", 1); got != nil {
		t.Fatalf("unknown ecosystem should return nil, got %+v", got)
	}
}

func TestLevenshtein(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"", "", 0},
		{"abc", "abc", 0},
		{"abc", "abd", 1},
		{"kitten", "sitting", 3},
		{"flask", "flsk", 1},
	}
	for _, c := range cases {
		if got := levenshtein(c.a, c.b); got != c.want {
			t.Errorf("levenshtein(%q,%q)=%d want %d", c.a, c.b, got, c.want)
		}
	}
}

func TestScanLockfilePyymal(t *testing.T) {
	tree := &deptree.DepTree{
		Ecosystem: deptree.EcosystemPyPI,
		Nodes: []deptree.Node{
			{Name: "pyymal", Version: "1.0.0", Ecosystem: deptree.EcosystemPyPI},
		},
	}
	findings := ScanLockfile(tree)
	if len(findings) == 0 {
		t.Fatalf("expected findings for pyymal")
	}
	if findings[0].Severity != "HIGH" {
		t.Fatalf("expected HIGH severity for distance-1 typosquat, got %s", findings[0].Severity)
	}
	if findings[0].Suggested != "pyyaml" {
		t.Fatalf("expected pyyaml suggestion, got %s", findings[0].Suggested)
	}
}

func TestScanLockfileAllowlist(t *testing.T) {
	tree := &deptree.DepTree{
		Ecosystem: deptree.EcosystemPyPI,
		Nodes: []deptree.Node{
			{Name: "pillow-simd", Version: "1.0.0", Ecosystem: deptree.EcosystemPyPI},
		},
	}
	findings := ScanLockfile(tree)
	if len(findings) != 0 {
		t.Fatalf("pillow-simd is allowlisted and should not fire, got %+v", findings)
	}
}

func TestIsAllowlisted(t *testing.T) {
	if !isAllowlisted("pillow-simd", "pillow") {
		t.Error("pillow-simd should be allowlisted against pillow")
	}
	if !isAllowlisted("requests_toolbelt", "requests") {
		t.Error("requests_toolbelt should be allowlisted against requests")
	}
	if isAllowlisted("pillos", "pillow") {
		t.Error("pillos should NOT be allowlisted against pillow")
	}
}
