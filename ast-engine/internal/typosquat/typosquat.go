// Package typosquat suggests the nearest legitimate package name for a
// suspected typosquat.  Algorithm: Levenshtein distance <= 2 against a
// curated top-N popular-packages list, with download-count tie-break.
package typosquat

import (
	_ "embed"
	"strings"

	"github.com/sentinel-ai/sentinel/ast-engine/internal/deptree"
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

// Finding is a single typosquat hit inside a lockfile scan.
type Finding struct {
	Package   string `json:"package"`
	Suggested string `json:"suggested"`
	Distance  int    `json:"distance"`
	Severity  string `json:"severity"`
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
		if isAllowlisted(candidate, name) {
			continue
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

// ScanLockfile checks every node in a dependency tree against the
// typosquat corpus.  Distance 1 maps to HIGH severity, distance 2 to
// MEDIUM.  Allow-listed variants are skipped.
func ScanLockfile(tree *deptree.DepTree) []Finding {
	if tree == nil {
		return nil
	}
	var findings []Finding
	for _, node := range tree.Nodes {
		suggestions := Suggest(string(node.Ecosystem), node.Name, 1)
		for _, s := range suggestions {
			sev := "MEDIUM"
			if s.Distance == 1 {
				sev = "HIGH"
			}
			findings = append(findings, Finding{
				Package:   node.Name,
				Suggested: s.Name,
				Distance:  s.Distance,
				Severity:  sev,
			})
		}
	}
	return findings
}

// isAllowlisted returns true when candidate is a known legitimate
// variant of a popular package (e.g. "pillow-simd" for "pillow").
func isAllowlisted(candidate, popular string) bool {
	candidate = strings.ToLower(candidate)
	popular = strings.ToLower(popular)
	if candidate == popular {
		return true
	}
	seps := []string{"-", "_", "."}
	for _, sep := range seps {
		if strings.HasPrefix(candidate, popular+sep) || strings.HasSuffix(candidate, sep+popular) {
			return true
		}
	}
	return false
}

// levenshtein computes the Damerau-Levenshtein distance (edit distance
// with insertion, deletion, substitution, and transposition).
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
	// Use a full matrix so we can look back two rows for transpositions.
	d := make([][]int, len(a)+1)
	for i := range d {
		d[i] = make([]int, len(b)+1)
		d[i][0] = i
	}
	for j := range d[0] {
		d[0][j] = j
	}
	for i := 1; i <= len(a); i++ {
		for j := 1; j <= len(b); j++ {
			cost := 1
			if a[i-1] == b[j-1] {
				cost = 0
			}
			d[i][j] = min3(
				d[i-1][j]+1,    // deletion
				d[i][j-1]+1,    // insertion
				d[i-1][j-1]+cost, // substitution
			)
			if i > 1 && j > 1 && a[i-1] == b[j-2] && a[i-2] == b[j-1] {
				if d[i][j] > d[i-2][j-2]+1 {
					d[i][j] = d[i-2][j-2] + 1 // transposition
				}
			}
		}
	}
	return d[len(a)][len(b)]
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
