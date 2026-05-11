package parsers

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/sentinel-ai/sentinel/ast-engine/internal/deptree"
	"gopkg.in/yaml.v3"
)

// ---------------------------------------------------------------------------
// package-lock.json — npm v7+ writes a "packages" object keyed by install path.
// We extract every entry that has a name + version + integrity.  v6 fallback
// uses the legacy "dependencies" tree.
// ---------------------------------------------------------------------------

type PackageLockJSONParser struct{}

func (PackageLockJSONParser) Name() string { return "package-lock.json" }

type packageLockFile struct {
	LockfileVersion int                       `json:"lockfileVersion"`
	Packages        map[string]packageEntry   `json:"packages"`
	Dependencies    map[string]legacyPkgEntry `json:"dependencies"`
}

type packageEntry struct {
	Name         string            `json:"name"`
	Version      string            `json:"version"`
	Resolved     string            `json:"resolved"`
	Integrity    string            `json:"integrity"`
	Dependencies map[string]string `json:"dependencies"`
	Dev          bool              `json:"dev"`
}

type legacyPkgEntry struct {
	Version      string                    `json:"version"`
	Resolved     string                    `json:"resolved"`
	Integrity    string                    `json:"integrity"`
	Dependencies map[string]legacyPkgEntry `json:"dependencies"`
	Requires     map[string]string         `json:"requires"`
}

func (p PackageLockJSONParser) Parse(content []byte) (*deptree.DepTree, error) {
	var lf packageLockFile
	if err := json.Unmarshal(content, &lf); err != nil {
		return nil, fmt.Errorf("package-lock.json: %w", err)
	}
	t := &deptree.DepTree{Ecosystem: deptree.EcosystemNPM}

	if len(lf.Packages) > 0 {
		// npm v7+ format
		for path, e := range lf.Packages {
			if path == "" {
				continue // root project
			}
			name := e.Name
			if name == "" {
				// derive from path like "node_modules/foo/node_modules/bar"
				parts := strings.Split(path, "node_modules/")
				name = parts[len(parts)-1]
				name = strings.TrimRight(name, "/")
			}
			if name == "" || e.Version == "" {
				continue
			}
			t.AddNode(deptree.Node{
				Ecosystem:     deptree.EcosystemNPM,
				Name:          name,
				Version:       e.Version,
				ResolvedURL:   e.Resolved,
				IntegrityHash: e.Integrity,
			})
		}
		// Edges based on declared deps (best-effort; precise resolution
		// in nested node_modules trees requires path walking).
		nameVersion := map[string]string{}
		for _, n := range t.Nodes {
			nameVersion[n.Name] = n.Version
		}
		for path, e := range lf.Packages {
			if path == "" {
				continue
			}
			parent := deptree.Node{
				Ecosystem: deptree.EcosystemNPM,
				Name:      coalesceName(e.Name, path),
				Version:   e.Version,
			}
			for childName := range e.Dependencies {
				if v, ok := nameVersion[childName]; ok {
					t.Edges = append(t.Edges, deptree.Edge{
						Parent: parent.Key(),
						Child:  (deptree.Node{Ecosystem: deptree.EcosystemNPM, Name: childName, Version: v}).Key(),
					})
				}
			}
		}
	} else {
		// npm v6 fallback
		var walk func(deps map[string]legacyPkgEntry)
		walk = func(deps map[string]legacyPkgEntry) {
			for name, e := range deps {
				t.AddNode(deptree.Node{
					Ecosystem:     deptree.EcosystemNPM,
					Name:          name,
					Version:       e.Version,
					ResolvedURL:   e.Resolved,
					IntegrityHash: e.Integrity,
				})
				walk(e.Dependencies)
			}
		}
		walk(lf.Dependencies)
	}
	t.Sort()
	return t, nil
}

func coalesceName(name, path string) string {
	if name != "" {
		return name
	}
	parts := strings.Split(path, "node_modules/")
	return strings.TrimRight(parts[len(parts)-1], "/")
}

// ---------------------------------------------------------------------------
// pnpm-lock.yaml — pnpm writes a "packages" map keyed by "/name/version".
// Newer versions use "name@version".
// ---------------------------------------------------------------------------

type PnpmLockParser struct{}

func (PnpmLockParser) Name() string { return "pnpm-lock.yaml" }

type pnpmLockFile struct {
	LockfileVersion any                    `yaml:"lockfileVersion"`
	Packages        map[string]pnpmPackage `yaml:"packages"`
}

type pnpmPackage struct {
	Resolution   pnpmResolution    `yaml:"resolution"`
	Dependencies map[string]string `yaml:"dependencies"`
}

type pnpmResolution struct {
	Integrity string `yaml:"integrity"`
	Tarball   string `yaml:"tarball"`
}

func (p PnpmLockParser) Parse(content []byte) (*deptree.DepTree, error) {
	var lf pnpmLockFile
	if err := yaml.Unmarshal(content, &lf); err != nil {
		return nil, fmt.Errorf("pnpm-lock.yaml: %w", err)
	}
	t := &deptree.DepTree{Ecosystem: deptree.EcosystemNPM}
	for key, pkg := range lf.Packages {
		name, version := splitPnpmKey(key)
		if name == "" || version == "" {
			continue
		}
		t.AddNode(deptree.Node{
			Ecosystem:     deptree.EcosystemNPM,
			Name:          name,
			Version:       version,
			ResolvedURL:   pkg.Resolution.Tarball,
			IntegrityHash: pkg.Resolution.Integrity,
		})
	}
	// Build edges based on declared deps.
	nameVersion := map[string]string{}
	for _, n := range t.Nodes {
		nameVersion[n.Name] = n.Version
	}
	for key, pkg := range lf.Packages {
		pname, pver := splitPnpmKey(key)
		if pname == "" {
			continue
		}
		parent := deptree.Node{Ecosystem: deptree.EcosystemNPM, Name: pname, Version: pver}
		for depName := range pkg.Dependencies {
			if v, ok := nameVersion[depName]; ok {
				t.Edges = append(t.Edges, deptree.Edge{
					Parent: parent.Key(),
					Child:  (deptree.Node{Ecosystem: deptree.EcosystemNPM, Name: depName, Version: v}).Key(),
				})
			}
		}
	}
	t.Sort()
	return t, nil
}

// splitPnpmKey understands the various pnpm lockfile key formats:
//   v5:  "/name/1.2.3"            "/@scope/name/1.2.3"
//   v6:  "/name@1.2.3"            "/@scope/name@1.2.3"
//   v7+: "name@1.2.3"             "@scope/name@1.2.3"
// peer-dep markers ("_xyz" or "(peer)") are trimmed from the version.
func splitPnpmKey(key string) (string, string) {
	rest := strings.TrimPrefix(key, "/")
	// Prefer @-separator (v6+).  For scoped packages the leading @ at
	// position 0 must not be treated as the separator.
	searchStart := 0
	if strings.HasPrefix(rest, "@") {
		searchStart = 1
	}
	if at := strings.Index(rest[searchStart:], "@"); at >= 0 {
		atPos := searchStart + at
		return rest[:atPos], stripPnpmPeer(rest[atPos+1:])
	}
	// Fall back to /-separator (v5).
	if lastSlash := strings.LastIndex(rest, "/"); lastSlash > 0 {
		return rest[:lastSlash], stripPnpmPeer(rest[lastSlash+1:])
	}
	return "", ""
}

// stripPnpmPeer drops "_peer-suffix" or "(peer-id)" trailers that pnpm appends.
func stripPnpmPeer(v string) string {
	if i := strings.Index(v, "_"); i >= 0 {
		v = v[:i]
	}
	if i := strings.Index(v, "("); i >= 0 {
		v = v[:i]
	}
	return v
}

// ---------------------------------------------------------------------------
// yarn.lock — Yarn classic (v1) is a custom non-standard format.
// Yarn berry (v2+) is YAML.  We detect berry by presence of "__metadata".
// ---------------------------------------------------------------------------

type YarnLockParser struct{}

func (YarnLockParser) Name() string { return "yarn.lock" }

func (p YarnLockParser) Parse(content []byte) (*deptree.DepTree, error) {
	if bytes.Contains(content, []byte("__metadata:")) {
		return parseYarnBerry(content)
	}
	return parseYarnClassic(content)
}

type yarnBerryFile struct {
	Packages map[string]yarnBerryPkg `yaml:",inline"`
}

type yarnBerryPkg struct {
	Version    string `yaml:"version"`
	Resolution string `yaml:"resolution"`
	Checksum   string `yaml:"checksum"`
}

func parseYarnBerry(content []byte) (*deptree.DepTree, error) {
	// Yarn berry yaml has top-level keys that are comma-joined dependency
	// patterns ("foo@npm:^1.0, foo@npm:^1.1").  Parse generically.
	root := map[string]any{}
	if err := yaml.Unmarshal(content, &root); err != nil {
		return nil, fmt.Errorf("yarn.lock(berry): %w", err)
	}
	t := &deptree.DepTree{Ecosystem: deptree.EcosystemNPM}
	for k, raw := range root {
		if k == "__metadata" {
			continue
		}
		entry, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		version, _ := entry["version"].(string)
		checksum, _ := entry["checksum"].(string)
		resolution, _ := entry["resolution"].(string)
		name := yarnNameFromKey(k)
		if name == "" || version == "" {
			continue
		}
		t.AddNode(deptree.Node{
			Ecosystem:     deptree.EcosystemNPM,
			Name:          name,
			Version:       version,
			ResolvedURL:   resolution,
			IntegrityHash: checksum,
		})
	}
	t.Sort()
	return t, nil
}

// yarnNameFromKey extracts the package name from a yarn key like
// `"foo@npm:^1.0, foo@npm:^1.1"` or `"@scope/pkg@npm:^1.0"`.
func yarnNameFromKey(k string) string {
	first := k
	if idx := strings.Index(k, ","); idx >= 0 {
		first = k[:idx]
	}
	first = strings.TrimSpace(first)
	first = strings.Trim(first, `"`)
	// strip the @version-spec
	atIdx := 0
	if strings.HasPrefix(first, "@") {
		atIdx = 1
	}
	if i := strings.Index(first[atIdx:], "@"); i >= 0 {
		return first[:atIdx+i]
	}
	return first
}

func parseYarnClassic(content []byte) (*deptree.DepTree, error) {
	t := &deptree.DepTree{Ecosystem: deptree.EcosystemNPM}
	scanner := bufio.NewScanner(bytes.NewReader(content))
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)

	var (
		currentName    string
		currentVersion string
		currentRes     string
		currentInteg   string
		inBlock        bool
	)
	flush := func() {
		if currentName != "" && currentVersion != "" {
			t.AddNode(deptree.Node{
				Ecosystem:     deptree.EcosystemNPM,
				Name:          currentName,
				Version:       currentVersion,
				ResolvedURL:   currentRes,
				IntegrityHash: currentInteg,
			})
		}
		currentName, currentVersion, currentRes, currentInteg = "", "", "", ""
		inBlock = false
	}

	for scanner.Scan() {
		raw := scanner.Text()
		if strings.HasPrefix(raw, "#") || strings.TrimSpace(raw) == "" {
			flush()
			continue
		}
		if !strings.HasPrefix(raw, " ") && !strings.HasPrefix(raw, "\t") {
			// New block header line e.g. `foo@^1.0.0, foo@^1.1.0:`
			flush()
			header := strings.TrimSuffix(raw, ":")
			currentName = yarnNameFromKey(header)
			inBlock = true
			continue
		}
		if !inBlock {
			continue
		}
		line := strings.TrimSpace(raw)
		switch {
		case strings.HasPrefix(line, "version "):
			currentVersion = strings.Trim(strings.TrimPrefix(line, "version "), `"`)
		case strings.HasPrefix(line, "resolved "):
			currentRes = strings.Trim(strings.TrimPrefix(line, "resolved "), `"`)
		case strings.HasPrefix(line, "integrity "):
			currentInteg = strings.TrimSpace(strings.TrimPrefix(line, "integrity "))
		}
	}
	flush()
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("yarn.lock(classic): %w", err)
	}
	t.Sort()
	return t, nil
}
