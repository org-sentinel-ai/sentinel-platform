package parsers

import (
	"fmt"
	"strings"

	"github.com/BurntSushi/toml"
	"github.com/sentinel-ai/sentinel/ast-engine/internal/deptree"
)

// ---------------------------------------------------------------------------
// Cargo.lock
//
// Cargo's lockfile (v3/v4) is TOML with the structure:
//
//   version = 3
//
//   [[package]]
//   name = "serde"
//   version = "1.0.197"
//   source = "registry+https://github.com/rust-lang/crates.io-index"
//   checksum = "abc..."
//   dependencies = [
//       "serde_derive 1.0.197 (registry+https://github.com/rust-lang/crates.io-index)",
//       "serde_other",
//   ]
//
// Dependency strings are either bare names ("serde") or fully-qualified
// "name version (source)" tuples. We accept both forms; for bare names
// we resolve to whichever single version of that crate appears in the
// lockfile (Cargo permits multiple major versions of the same crate
// but only one without explicit disambiguation).
// ---------------------------------------------------------------------------

type CargoLockParser struct{}

func (CargoLockParser) Name() string { return "Cargo.lock" }

type cargoLockFile struct {
	Version int           `toml:"version"`
	Package []cargoPackage `toml:"package"`
}

type cargoPackage struct {
	Name         string   `toml:"name"`
	Version      string   `toml:"version"`
	Source       string   `toml:"source"`
	Checksum     string   `toml:"checksum"`
	Dependencies []string `toml:"dependencies"`
}

func (p CargoLockParser) Parse(content []byte) (*deptree.DepTree, error) {
	var f cargoLockFile
	if err := toml.Unmarshal(content, &f); err != nil {
		return nil, fmt.Errorf("Cargo.lock: %w", err)
	}
	t := &deptree.DepTree{Ecosystem: deptree.EcosystemCargo}

	// First pass: register every package. A crate may appear multiple
	// times with different versions; track all versions seen per name so
	// bare-name dependency strings can be resolved when there is exactly
	// one candidate.
	versionsByName := map[string][]string{}
	for _, pkg := range f.Package {
		if pkg.Name == "" || pkg.Version == "" {
			continue
		}
		t.AddNode(deptree.Node{
			Ecosystem:     deptree.EcosystemCargo,
			Name:          pkg.Name,
			Version:       pkg.Version,
			ResolvedURL:   pkg.Source,
			IntegrityHash: pkg.Checksum,
		})
		versionsByName[pkg.Name] = append(versionsByName[pkg.Name], pkg.Version)
	}

	// Second pass: edges from each package to its declared dependencies.
	for _, pkg := range f.Package {
		if pkg.Name == "" || pkg.Version == "" {
			continue
		}
		parent := deptree.Node{
			Ecosystem: deptree.EcosystemCargo,
			Name:      pkg.Name,
			Version:   pkg.Version,
		}
		for _, dep := range pkg.Dependencies {
			depName, depVersion := splitCargoDep(dep)
			if depName == "" {
				continue
			}
			if depVersion == "" {
				// Bare name: only resolve if unambiguous.
				cands := versionsByName[depName]
				if len(cands) != 1 {
					continue
				}
				depVersion = cands[0]
			} else {
				// Confirm the version is present; otherwise skip rather
				// than fabricate a missing node.
				found := false
				for _, v := range versionsByName[depName] {
					if v == depVersion {
						found = true
						break
					}
				}
				if !found {
					continue
				}
			}
			child := deptree.Node{
				Ecosystem: deptree.EcosystemCargo,
				Name:      depName,
				Version:   depVersion,
			}
			t.Edges = append(t.Edges, deptree.Edge{
				Parent: parent.Key(),
				Child:  child.Key(),
			})
		}
	}

	t.Sort()
	return t, nil
}

// splitCargoDep parses a Cargo.lock dependency string. Accepted forms:
//
//	"serde"
//	"serde 1.0.197"
//	"serde 1.0.197 (registry+https://github.com/rust-lang/crates.io-index)"
func splitCargoDep(s string) (name, version string) {
	s = strings.TrimSpace(s)
	if s == "" {
		return "", ""
	}
	// Trim any trailing "(source)" segment.
	if i := strings.Index(s, " ("); i >= 0 {
		s = s[:i]
	}
	parts := strings.SplitN(s, " ", 2)
	name = parts[0]
	if len(parts) == 2 {
		version = strings.TrimSpace(parts[1])
	}
	return name, version
}
