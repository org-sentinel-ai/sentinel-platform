package sir

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// DivergenceReport captures the outcome of a structural hash comparison.
type DivergenceReport struct {
	Matches         bool
	SuspiciousFiles []string
	SuspiciousScore float64
}

// HashDivergence flags structural drift between a baseline and current tree.
// The suspicious score uses coarse 0.5 increments and is capped at 1.0 so
// that benign refactors stay well below the alert threshold.
func HashDivergence(currentDir, baselineDir string, isPatchBump bool) (DivergenceReport, error) {
	return hashDivergence(currentDir, baselineDir, isPatchBump, nil)
}

// SourceDivergence compares a published package tree against its upstream
// git-tag tree (the xz-utils detection), suppressing files that legitimately
// differ between a published artifact and its source (build-generated
// metadata: PKG-INFO, *.egg-info, npm-injected package.json fields). Each
// tree is descended into its single top-level directory first so that the
// "<name>-<version>/" vs "<repo>-<tag>/" archive prefixes line up.
func SourceDivergence(publishedDir, gitTagDir string, isPatchBump bool) (DivergenceReport, error) {
	return hashDivergence(descendSingle(publishedDir), descendSingle(gitTagDir), isPatchBump, isExpectedDivergent)
}

func hashDivergence(currentDir, baselineDir string, isPatchBump bool, ignore func(string) bool) (DivergenceReport, error) {
	currentRoot, currentFiles, err := PackageHash(currentDir)
	if err != nil {
		return DivergenceReport{}, err
	}
	baselineRoot, baselineFiles, err := PackageHash(baselineDir)
	if err != nil {
		return DivergenceReport{}, err
	}
	if ignore != nil {
		currentFiles = filterPaths(currentFiles, ignore)
		baselineFiles = filterPaths(baselineFiles, ignore)
		// Root hash no longer reflects the filtered set; recompute equality
		// from the filtered file maps below instead of the precomputed roots.
		currentRoot, baselineRoot = mapHash(currentFiles), mapHash(baselineFiles)
	}

	report := DivergenceReport{
		Matches: currentRoot == baselineRoot,
	}
	if report.Matches {
		return report, nil
	}

	changed := make(map[string]struct{})
	for p := range currentFiles {
		if baselineFiles[p] != currentFiles[p] {
			changed[p] = struct{}{}
		}
	}
	for p := range baselineFiles {
		if _, ok := currentFiles[p]; !ok {
			changed[p] = struct{}{}
		}
	}

	for p := range changed {
		report.SuspiciousFiles = append(report.SuspiciousFiles, p)
	}
	sort.Strings(report.SuspiciousFiles)

	totalDistinct := len(currentFiles)
	for p := range baselineFiles {
		if _, ok := currentFiles[p]; !ok {
			totalDistinct++
		}
	}
	score := 0.0
	if totalDistinct > 0 {
		score = float64(len(changed)) / float64(totalDistinct)
	}

	var buildBytes, sourceBytes int64
	for p := range changed {
		b, err := changedFileBytes(currentDir, baselineDir, p)
		if err != nil {
			return DivergenceReport{}, err
		}
		switch {
		case isBuildOrTest(p):
			buildBytes += b
		case isSource(p):
			sourceBytes += b
		}
	}

	if isPatchBump {
		score += 0.5
	}
	if buildBytes > sourceBytes {
		score += 0.5
	}
	if score > 1.0 {
		score = 1.0
	}
	report.SuspiciousScore = score
	return report, nil
}

func changedFileBytes(dirA, dirB string, path string) (int64, error) {
	var a, b []byte
	if data, err := os.ReadFile(filepath.Join(dirA, path)); err == nil {
		a = data
	} else if !os.IsNotExist(err) {
		return 0, err
	}
	if data, err := os.ReadFile(filepath.Join(dirB, path)); err == nil {
		b = data
	} else if !os.IsNotExist(err) {
		return 0, err
	}
	if len(a) > len(b) {
		return int64(len(a)), nil
	}
	return int64(len(b)), nil
}

func isBuildOrTest(path string) bool {
	lower := strings.ToLower(path)
	if strings.Contains(lower, "/tests/") || strings.Contains(lower, "/test/") {
		return true
	}
	if strings.Contains(lower, ".github/workflows/") {
		return true
	}
	if strings.Contains(lower, "/build/") {
		return true
	}
	switch filepath.Base(lower) {
	case "makefile", "setup.py", "cmakelists.txt", "configure", "dockerfile":
		return true
	}
	switch strings.ToLower(filepath.Ext(path)) {
	case ".sh", ".bash", ".zsh", ".ps1", ".bat", ".cmd", ".mk":
		return true
	}
	return false
}

func isSource(path string) bool {
	switch strings.ToLower(filepath.Ext(path)) {
	case ".py", ".js", ".ts", ".mjs", ".cjs", ".jsx", ".tsx", ".go", ".java", ".rs":
		return true
	}
	return false
}

// descendSingle returns the single top-level subdirectory of dir when dir
// contains exactly one entry and it is a directory (the "<name>-<version>/"
// prefix that sdist and git archives both carry); otherwise dir itself.
func descendSingle(dir string) string {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return dir
	}
	var dirs []os.DirEntry
	for _, e := range entries {
		if e.Name() == ".sentinel-fetched" {
			continue
		}
		dirs = append(dirs, e)
	}
	if len(dirs) == 1 && dirs[0].IsDir() {
		return filepath.Join(dir, dirs[0].Name())
	}
	return dir
}

// isExpectedDivergent reports paths that legitimately differ between a
// published artifact and its git tag, so they don't inflate the suspicion
// score. These are build-time metadata, not attacker-controlled payload.
func isExpectedDivergent(path string) bool {
	lower := strings.ToLower(path)
	switch {
	case strings.Contains(lower, ".egg-info/"),
		strings.HasSuffix(lower, "pkg-info"),
		strings.HasSuffix(lower, "setup.cfg"),
		strings.HasSuffix(lower, ".dist-info/record"),
		filepath.Base(lower) == "package.json", // npm injects _id/_integrity/dist
		filepath.Base(lower) == ".npmignore",
		filepath.Base(lower) == ".gitignore",
		filepath.Base(lower) == "npm-shrinkwrap.json":
		return true
	}
	return false
}

func filterPaths(files map[string]string, ignore func(string) bool) map[string]string {
	out := make(map[string]string, len(files))
	for p, h := range files {
		if ignore(p) {
			continue
		}
		out[p] = h
	}
	return out
}

// mapHash computes a stable hash over a path->filehash map so two filtered
// file sets can be compared for structural equality.
func mapHash(files map[string]string) string {
	paths := make([]string, 0, len(files))
	for p := range files {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	h := sha256.New()
	for _, p := range paths {
		h.Write([]byte(p))
		h.Write([]byte{0})
		h.Write([]byte(files[p]))
		h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil))
}
