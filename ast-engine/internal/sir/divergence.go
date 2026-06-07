package sir

import (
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
	currentRoot, currentFiles, err := PackageHash(currentDir)
	if err != nil {
		return DivergenceReport{}, err
	}
	baselineRoot, baselineFiles, err := PackageHash(baselineDir)
	if err != nil {
		return DivergenceReport{}, err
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
