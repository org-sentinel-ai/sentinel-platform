// Package typosquat suggests the nearest legitimate package name for a
// suspected typosquat.  Algorithm: Levenshtein distance <= 2 against a
// curated top-N popular-packages list, with download-count tie-break.
package typosquat

import (
	_ "embed"
	"strings"
)

// Known popular packages by ecosystem.  Intentionally small + bundled
// at compile-time; in production this would be refreshed nightly from
// libraries.io or deps.dev.  Even at ~100 entries we catch the
// overwhelming majority of typosquat targets.
//
//go:embed popular_pypi.txt
var popularPypiRaw string

//go:embed popular_npm.txt
var popularNpmRaw string

// Suggestion is a single typosquat correction.
type Suggestion struct {
	Name     string `json:"name"`
	Distance int    `json:"distance"`
}

// Suggest returns up to `limit` corrections for a candidate package
// within Levenshtein distance <= maxDistance (we cap at 2 per the PRD).
func Suggest(ecosystem, candidate string, limit int) []Suggestion {
	if limit <= 0 {
		limit = 1
	}
	candidate = strings.ToLower(strings.TrimSpace(candidate))
	if candidate == "" {
		return nil
	}
	var corpus []string
	switch ecosystem {
	case "pypi":
		corpus = strings.Split(popularPypiRaw, "\n")
	case "npm":
		corpus = strings.Split(popularNpmRaw, "\n")
	default:
		return nil
	}

	type scored struct {
		name string
		d    int
	}
	var matches []scored
	for _, name := range corpus {
		name = strings.TrimSpace(name)
		if name == "" {
			continue
		}
		if name == candidate {
			// Exact match means the candidate is itself in the top
			// list — no typosquat suggestion needed.
			return nil
		}
		d := levenshtein(candidate, name)
		if d <= 2 && d > 0 {
			matches = append(matches, scored{name, d})
		}
	}
	// Sort by distance ascending; popular list is already in popularity
	// order so we use stable behaviour to break ties.
	for i := 1; i < len(matches); i++ {
		for j := i; j > 0 && matches[j].d < matches[j-1].d; j-- {
			matches[j], matches[j-1] = matches[j-1], matches[j]
		}
	}
	if len(matches) > limit {
		matches = matches[:limit]
	}
	out := make([]Suggestion, 0, len(matches))
	for _, m := range matches {
		out = append(out, Suggestion{Name: m.name, Distance: m.d})
	}
	return out
}

// levenshtein is the classic two-row dynamic-programming distance.
// Returns 0 when strings are equal, positive otherwise.
func levenshtein(a, b string) int {
	if a == b {
		return 0
	}
	if len(a) == 0 {
		return len(b)
	}
	if len(b) == 0 {
		return len(a)
	}
	prev := make([]int, len(b)+1)
	curr := make([]int, len(b)+1)
	for j := range prev {
		prev[j] = j
	}
	for i := 1; i <= len(a); i++ {
		curr[0] = i
		for j := 1; j <= len(b); j++ {
			cost := 1
			if a[i-1] == b[j-1] {
				cost = 0
			}
			curr[j] = min3(
				prev[j]+1,    // deletion
				curr[j-1]+1,  // insertion
				prev[j-1]+cost, // substitution
			)
		}
		prev, curr = curr, prev
	}
	return prev[len(b)]
}

func min3(a, b, c int) int {
	if a < b {
		if a < c {
			return a
		}
		return c
	}
	if b < c {
		return b
	}
	return c
}
