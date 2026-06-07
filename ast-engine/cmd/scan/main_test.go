package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestCLIScanTestdata(t *testing.T) {
	// Build the CLI binary.
	bin := filepath.Join(t.TempDir(), "sentinel-scan")
	out, err := exec.Command("go", "build", "-o", bin, ".").CombinedOutput()
	if err != nil {
		t.Fatalf("build scan CLI: %v\n%s", err, out)
	}

	t.Run("scan testdata with no-osv", func(t *testing.T) {
		cmd := exec.Command(bin, "--path", "../../testdata", "--no-osv", "--json")
		cmd.Dir = filepath.Dir(bin)
		out, err := cmd.CombinedOutput()
		if err != nil {
			// Exit code 1 only if gate fails; with no findings it should be 0.
			t.Fatalf("scan failed: %v\n%s", err, out)
		}
		if !strings.Contains(string(out), `"findings"`) {
			t.Fatalf("expected JSON findings field, got:\n%s", out)
		}
	})

	t.Run("sbom generation", func(t *testing.T) {
		sbomFile := filepath.Join(t.TempDir(), "sbom.json")
		cmd := exec.Command(bin, "--path", "../../testdata", "--no-osv", "--sbom", sbomFile)
		cmd.Dir = filepath.Dir(bin)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("scan with sbom failed: %v\n%s", err, out)
		}
		data, err := os.ReadFile(sbomFile)
		if err != nil {
			t.Fatalf("sbom file not created: %v", err)
		}
		if !strings.Contains(string(data), `"bomFormat"`) {
			t.Fatalf("expected CycloneDX bomFormat field, got:\n%s", data)
		}
	})

	t.Run("gate pass on testdata", func(t *testing.T) {
		cmd := exec.Command(bin, "--path", "../../testdata", "--no-osv", "--fail-on", "HIGH")
		cmd.Dir = filepath.Dir(bin)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("expected gate to pass on testdata: %v\n%s", err, out)
		}
		_ = out
	})
}

func TestDiscoverLockfiles(t *testing.T) {
	root := t.TempDir()
	os.WriteFile(filepath.Join(root, "go.mod"), []byte("module example\n"), 0644)
	os.WriteFile(filepath.Join(root, "go.sum"), []byte(""), 0644)
	os.Mkdir(filepath.Join(root, "node_modules"), 0755)
	os.WriteFile(filepath.Join(root, "node_modules", "package-lock.json"), []byte("{}"), 0644)

	files, err := discoverLockfiles(root)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(files) != 2 {
		t.Fatalf("expected 2 lockfiles, got %d: %v", len(files), files)
	}
}

func TestShouldFail(t *testing.T) {
	findings := []finding{{Severity: "MEDIUM"}}
	if shouldFail(findings, "HIGH") {
		t.Error("MEDIUM should not fail HIGH gate")
	}
	findings = []finding{{Severity: "HIGH"}}
	if !shouldFail(findings, "HIGH") {
		t.Error("HIGH should fail HIGH gate")
	}
	findings = []finding{{Severity: "CRITICAL"}}
	if !shouldFail(findings, "HIGH") {
		t.Error("CRITICAL should fail HIGH gate")
	}
}
