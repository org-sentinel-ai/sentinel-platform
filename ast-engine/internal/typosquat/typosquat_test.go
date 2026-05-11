package typosquat

import "testing"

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
