package parsers

import (
	"bufio"
	"bytes"
	"fmt"
	"strings"

	"github.com/BurntSushi/toml"
	"github.com/sentinel-ai/sentinel/ast-engine/internal/deptree"
)

// ---------------------------------------------------------------------------
// uv.lock — TOML, structured roughly like:
//
//   [[package]]
//   name = "requests"
//   version = "2.31.0"
//   source = { registry = "https://pypi.org/simple" }
//   wheels = [{ url = "...", hash = "sha256:..." }]
//
//   [[package.dependencies]]
//   name = "urllib3"
// ---------------------------------------------------------------------------

type UvLockParser struct{}

func (UvLockParser) Name() string { return "uv.lock" }

type uvLockFile struct {
	Package []uvPackage `toml:"package"`
}

type uvPackage struct {
	Name         string         `toml:"name"`
	Version      string         `toml:"version"`
	Source       map[string]any `toml:"source"`
	Wheels       []uvWheel      `toml:"wheels"`
	Sdist        *uvWheel       `toml:"sdist"`
	Dependencies []uvDep        `toml:"dependencies"`
}

type uvWheel struct {
	URL  string `toml:"url"`
	Hash string `toml:"hash"`
}

type uvDep struct {
	Name string `toml:"name"`
}

func (p UvLockParser) Parse(content []byte) (*deptree.DepTree, error) {
	var f uvLockFile
	if err := toml.Unmarshal(content, &f); err != nil {
		return nil, fmt.Errorf("uv.lock: %w", err)
	}
	t := &deptree.DepTree{Ecosystem: deptree.EcosystemPyPI}
	versionByName := map[string]string{}
	for _, pkg := range f.Package {
		versionByName[pkg.Name] = pkg.Version
		url, hash := "", ""
		if len(pkg.Wheels) > 0 {
			url, hash = pkg.Wheels[0].URL, pkg.Wheels[0].Hash
		} else if pkg.Sdist != nil {
			url, hash = pkg.Sdist.URL, pkg.Sdist.Hash
		}
		t.AddNode(deptree.Node{
			Ecosystem:     deptree.EcosystemPyPI,
			Name:          pkg.Name,
			Version:       pkg.Version,
			ResolvedURL:   url,
			IntegrityHash: hash,
		})
	}
	for _, pkg := range f.Package {
		parent := deptree.Node{Ecosystem: deptree.EcosystemPyPI, Name: pkg.Name, Version: pkg.Version}
		for _, dep := range pkg.Dependencies {
			if v, ok := versionByName[dep.Name]; ok {
				child := deptree.Node{Ecosystem: deptree.EcosystemPyPI, Name: dep.Name, Version: v}
				t.Edges = append(t.Edges, deptree.Edge{Parent: parent.Key(), Child: child.Key()})
			}
		}
	}
	t.Sort()
	return t, nil
}

// ---------------------------------------------------------------------------
// poetry.lock — TOML, same [[package]] shape but with files = [...]
// ---------------------------------------------------------------------------

type PoetryLockParser struct{}

func (PoetryLockParser) Name() string { return "poetry.lock" }

type poetryLockFile struct {
	Package []poetryPackage `toml:"package"`
}

type poetryPackage struct {
	Name         string             `toml:"name"`
	Version      string             `toml:"version"`
	Files        []poetryFile       `toml:"files"`
	Dependencies map[string]any     `toml:"dependencies"`
}

type poetryFile struct {
	File string `toml:"file"`
	Hash string `toml:"hash"`
}

func (p PoetryLockParser) Parse(content []byte) (*deptree.DepTree, error) {
	var f poetryLockFile
	if err := toml.Unmarshal(content, &f); err != nil {
		return nil, fmt.Errorf("poetry.lock: %w", err)
	}
	t := &deptree.DepTree{Ecosystem: deptree.EcosystemPyPI}
	versionByName := map[string]string{}
	for _, pkg := range f.Package {
		versionByName[pkg.Name] = pkg.Version
		hash := ""
		if len(pkg.Files) > 0 {
			hash = pkg.Files[0].Hash
		}
		t.AddNode(deptree.Node{
			Ecosystem:     deptree.EcosystemPyPI,
			Name:          pkg.Name,
			Version:       pkg.Version,
			IntegrityHash: hash,
		})
	}
	for _, pkg := range f.Package {
		parent := deptree.Node{Ecosystem: deptree.EcosystemPyPI, Name: pkg.Name, Version: pkg.Version}
		for depName := range pkg.Dependencies {
			if v, ok := versionByName[depName]; ok {
				child := deptree.Node{Ecosystem: deptree.EcosystemPyPI, Name: depName, Version: v}
				t.Edges = append(t.Edges, deptree.Edge{Parent: parent.Key(), Child: child.Key()})
			}
		}
	}
	t.Sort()
	return t, nil
}

// ---------------------------------------------------------------------------
// requirements.txt + pip-tools output
//
//   pkg==1.2.3
//   pkg==1.2.3 \
//       --hash=sha256:abc...
//   # comments are skipped, as are -r / -e directives.
// ---------------------------------------------------------------------------

type RequirementsParser struct{}

func (RequirementsParser) Name() string { return "requirements.txt" }

func (p RequirementsParser) Parse(content []byte) (*deptree.DepTree, error) {
	t := &deptree.DepTree{Ecosystem: deptree.EcosystemPyPI}
	scanner := bufio.NewScanner(bytes.NewReader(content))
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)

	var (
		currentName    string
		currentVersion string
		currentHash    string
	)
	flush := func() {
		if currentName == "" || currentVersion == "" {
			return
		}
		t.AddNode(deptree.Node{
			Ecosystem:     deptree.EcosystemPyPI,
			Name:          currentName,
			Version:       currentVersion,
			IntegrityHash: currentHash,
			Direct:        true,
		})
		currentName, currentVersion, currentHash = "", "", ""
	}

	for scanner.Scan() {
		raw := scanner.Text()
		line := strings.TrimSpace(raw)
		// Continuation lines (--hash=...) often start with --
		if strings.HasPrefix(line, "--hash=") {
			if currentHash == "" {
				currentHash = strings.TrimPrefix(line, "--hash=")
				// strip trailing backslash if any
				currentHash = strings.TrimSuffix(currentHash, "\\")
				currentHash = strings.TrimSpace(currentHash)
			}
			continue
		}
		if line == "" || strings.HasPrefix(line, "#") {
			flush()
			continue
		}
		// Skip pip directives.
		if strings.HasPrefix(line, "-") {
			continue
		}
		flush()
		// Strip trailing backslash + inline comment.
		line = strings.TrimSuffix(line, "\\")
		if idx := strings.Index(line, " #"); idx >= 0 {
			line = line[:idx]
		}
		line = strings.TrimSpace(line)
		// Only "==" pins are deterministic enough to record.
		idx := strings.Index(line, "==")
		if idx < 0 {
			continue
		}
		name := strings.TrimSpace(line[:idx])
		rest := strings.TrimSpace(line[idx+2:])
		// rest may end with markers, e.g. "1.0 ; python_version>='3'"
		if semi := strings.Index(rest, ";"); semi >= 0 {
			rest = strings.TrimSpace(rest[:semi])
		}
		if name == "" || rest == "" {
			continue
		}
		currentName, currentVersion = name, rest
	}
	flush()
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("requirements.txt: %w", err)
	}
	t.Sort()
	return t, nil
}
