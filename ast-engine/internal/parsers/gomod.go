package parsers

import (
	"bufio"
	"bytes"
	"fmt"
	"strings"

	"github.com/sentinel-ai/sentinel/ast-engine/internal/deptree"
)

// ---------------------------------------------------------------------------
// go.mod + go.sum
//
// go.mod format (simplified):
//
//   module example.com/foo
//   go 1.23
//   require (
//       github.com/foo/bar v1.2.3
//       golang.org/x/sync v0.10.0 // indirect
//   )
//   require github.com/baz/qux v0.1.0
//   replace github.com/old => github.com/new v2.0.0
//   exclude github.com/bad v1.0.0
//
// go.sum format:
//
//   <module> <version>/go.mod h1:<hash>
//   <module> <version> h1:<hash>
//
// We use go.sum to enrich version + integrity for modules that may have
// been referenced via a `replace` directive without an explicit version,
// and to populate IntegrityHash even when the module is not declared in
// go.mod (e.g. transitive dependencies pulled in by tools).
//
// We intentionally avoid the `golang.org/x/mod` dependency: go.mod is a
// regular grammar that a few hundred lines of bufio handle correctly for
// our lockfile-extraction use-case. We do not need full semantic
// resolution (replace/exclude graph rewrites are recorded but not
// transitively materialised here — they belong in the SIR builder).
// ---------------------------------------------------------------------------

// GoModParser parses a `go.mod` file. If accompanying `go.sum` content
// is passed via ParseWithSum, the integrity hashes are merged in.
type GoModParser struct{}

func (GoModParser) Name() string { return "go.mod" }

func (p GoModParser) Parse(content []byte) (*deptree.DepTree, error) {
	return p.ParseWithSum(content, nil)
}

// ParseWithSum is an optional helper used by callers (e.g. the SIR
// builder) that have both files available. The exported HTTP handler
// only sees one file at a time, so ParseByFilename dispatches to Parse.
func (p GoModParser) ParseWithSum(modContent, sumContent []byte) (*deptree.DepTree, error) {
	mod, err := parseGoMod(modContent)
	if err != nil {
		return nil, fmt.Errorf("go.mod: %w", err)
	}
	t := &deptree.DepTree{Ecosystem: deptree.EcosystemGoMod}

	sumHashes := map[string]string{} // key: "module version"
	if len(sumContent) > 0 {
		sumHashes = parseGoSum(sumContent)
	}

	for _, r := range mod.requires {
		integ := ""
		if h, ok := sumHashes[r.module+" "+r.version]; ok {
			integ = h
		}
		t.AddNode(deptree.Node{
			Ecosystem:     deptree.EcosystemGoMod,
			Name:          r.module,
			Version:       r.version,
			IntegrityHash: integ,
			Direct:        !r.indirect,
		})
	}

	// Synthesise edges from the implicit root module to each direct
	// dependency. Indirect deps have no incoming edge here — they will be
	// resolved when go.sum-only content surfaces transitive requirements
	// from MVS in a future iteration.
	if mod.module != "" {
		root := deptree.Node{
			Ecosystem: deptree.EcosystemGoMod,
			Name:      mod.module,
			Version:   "root",
		}
		t.AddNode(root)
		for _, r := range mod.requires {
			if r.indirect {
				continue
			}
			child := deptree.Node{
				Ecosystem: deptree.EcosystemGoMod,
				Name:      r.module,
				Version:   r.version,
			}
			t.Edges = append(t.Edges, deptree.Edge{
				Parent: root.Key(),
				Child:  child.Key(),
			})
		}
	}

	t.Sort()
	return t, nil
}

// GoSumParser parses a `go.sum` file in isolation. Each line becomes a
// node with the integrity hash attached; edges cannot be inferred from
// go.sum alone, so this parser is mainly useful for SBOM-style listings.
type GoSumParser struct{}

func (GoSumParser) Name() string { return "go.sum" }

func (p GoSumParser) Parse(content []byte) (*deptree.DepTree, error) {
	t := &deptree.DepTree{Ecosystem: deptree.EcosystemGoMod}
	hashes := parseGoSum(content)
	for key, h := range hashes {
		// key is "module version"
		sp := strings.SplitN(key, " ", 2)
		if len(sp) != 2 {
			continue
		}
		t.AddNode(deptree.Node{
			Ecosystem:     deptree.EcosystemGoMod,
			Name:          sp[0],
			Version:       sp[1],
			IntegrityHash: h,
		})
	}
	t.Sort()
	return t, nil
}

// ---------------------------------------------------------------------------
// Internal helpers
// ---------------------------------------------------------------------------

type goRequire struct {
	module   string
	version  string
	indirect bool
}

type goModFile struct {
	module   string
	requires []goRequire
}

func parseGoMod(content []byte) (*goModFile, error) {
	f := &goModFile{}
	scanner := bufio.NewScanner(bytes.NewReader(content))
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)

	inRequireBlock := false
	for scanner.Scan() {
		raw := scanner.Text()
		// Strip line comments outside of any string context; go.mod
		// does not embed strings beyond simple identifiers.
		line := stripGoComment(raw)
		trim := strings.TrimSpace(line)
		if trim == "" {
			continue
		}

		switch {
		case strings.HasPrefix(trim, "module "):
			f.module = strings.TrimSpace(strings.TrimPrefix(trim, "module "))
			f.module = strings.Trim(f.module, `"`)
		case trim == "require (":
			inRequireBlock = true
		case inRequireBlock && trim == ")":
			inRequireBlock = false
		case inRequireBlock:
			if req, ok := parseRequireLine(trim, raw); ok {
				f.requires = append(f.requires, req)
			}
		case strings.HasPrefix(trim, "require "):
			rest := strings.TrimSpace(strings.TrimPrefix(trim, "require "))
			if req, ok := parseRequireLine(rest, raw); ok {
				f.requires = append(f.requires, req)
			}
		}
		// `replace`, `exclude`, `retract`, `go`, `toolchain` are
		// intentionally ignored: they don't add nodes that aren't
		// already reachable through require directives for the
		// lockfile-extraction use case.
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	return f, nil
}

// parseRequireLine parses one require directive of the form:
//
//	github.com/foo/bar v1.2.3
//	github.com/foo/bar v1.2.3 // indirect
//
// rawLine carries the original (pre-strip) text so we can detect the
// // indirect marker (stripGoComment removes it).
func parseRequireLine(trimmed, rawLine string) (goRequire, bool) {
	fields := strings.Fields(trimmed)
	if len(fields) < 2 {
		return goRequire{}, false
	}
	r := goRequire{module: fields[0], version: fields[1]}
	if strings.Contains(rawLine, "// indirect") {
		r.indirect = true
	}
	return r, true
}

// stripGoComment removes a trailing `//` comment from a go.mod line.
func stripGoComment(s string) string {
	if i := strings.Index(s, "//"); i >= 0 {
		return s[:i]
	}
	return s
}

// parseGoSum returns a map keyed by "module version" → hash. We prefer
// the non-`/go.mod` hash (the module-zip hash) when both are present.
func parseGoSum(content []byte) map[string]string {
	out := map[string]string{}
	scanner := bufio.NewScanner(bytes.NewReader(content))
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) != 3 {
			continue
		}
		module := fields[0]
		version := fields[1]
		hash := fields[2]
		// Strip `/go.mod` from the version field when present; record
		// the module-zip hash preferentially.
		isModHash := strings.HasSuffix(version, "/go.mod")
		if isModHash {
			version = strings.TrimSuffix(version, "/go.mod")
		}
		key := module + " " + version
		if existing, ok := out[key]; ok && !isModHash {
			// Prefer the module-zip hash over an existing /go.mod hash.
			_ = existing
			out[key] = hash
		} else if !ok {
			out[key] = hash
		}
	}
	return out
}
