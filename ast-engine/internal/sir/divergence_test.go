package sir

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestPackageHash(t *testing.T) {
	dir := t.TempDir()
	files := map[string]string{
		"a.py":     "print(1)\n",
		"b.go":     "package main\n",
		"sub/c.js": "console.log(1);\n",
	}
	for p, content := range files {
		full := filepath.Join(dir, p)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	root, hashes, err := PackageHash(dir)
	if err != nil {
		t.Fatalf("PackageHash: %v", err)
	}
	if root == "" {
		t.Fatal("expected non-empty root hash")
	}
	if len(hashes) != len(files) {
		t.Fatalf("expected %d hashes, got %d", len(files), len(hashes))
	}
	for p := range files {
		if _, ok := hashes[p]; !ok {
			t.Fatalf("missing hash for %s", p)
		}
	}

	// Identical copy must yield the same root hash.
	dir2 := t.TempDir()
	for p, content := range files {
		full := filepath.Join(dir2, p)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	root2, _, err := PackageHash(dir2)
	if err != nil {
		t.Fatalf("PackageHash: %v", err)
	}
	if root != root2 {
		t.Fatalf("expected identical root hashes, got %s vs %s", root, root2)
	}
}

func TestHashDivergenceXZ(t *testing.T) {
	_, caller, _, _ := runtime.Caller(0)
	repo := filepath.Join(filepath.Dir(caller), "..", "..", "..")
	baseline := filepath.Join(repo, "corpus", "xz-staged-backdoor", "src")
	current := filepath.Join(repo, "corpus", "xz-staged-backdoor", "dist")

	report, err := HashDivergence(current, baseline, true)
	if err != nil {
		t.Fatalf("HashDivergence: %v", err)
	}
	if report.Matches {
		t.Fatal("expected divergence for xz backdoor")
	}
	if report.SuspiciousScore < 0.5 {
		t.Fatalf("expected high suspicious score, got %f", report.SuspiciousScore)
	}
	if len(report.SuspiciousFiles) == 0 {
		t.Fatal("expected suspicious files")
	}
	foundPayload := false
	for _, f := range report.SuspiciousFiles {
		if f == "post_install_payload.sh" {
			foundPayload = true
		}
	}
	if !foundPayload {
		t.Fatalf("expected post_install_payload.sh in suspicious files, got %v", report.SuspiciousFiles)
	}
}

func TestHashDivergenceBenignPatches(t *testing.T) {
	for i := 0; i < 20; i++ {
		baseline := t.TempDir()
		current := t.TempDir()

		// Create 25 identical files in both directories.
		for j := 0; j < 25; j++ {
			name := fmt.Sprintf("file_%02d.py", j)
			content := []byte(fmt.Sprintf("# module %d\nprint(%d)\n", j, j))
			if err := os.WriteFile(filepath.Join(baseline, name), content, 0o644); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(current, name), content, 0o644); err != nil {
				t.Fatal(err)
			}
		}

		// Change one trivial file in the current directory.
		changed := fmt.Sprintf("file_%02d.py", i%25)
		content := []byte(fmt.Sprintf("# module %d - patched\nprint(%d)\n", i%25, i%25))
		if err := os.WriteFile(filepath.Join(current, changed), content, 0o644); err != nil {
			t.Fatal(err)
		}

		report, err := HashDivergence(current, baseline, false)
		if err != nil {
			t.Fatalf("iteration %d: HashDivergence: %v", i, err)
		}
		if report.Matches {
			t.Fatalf("iteration %d: expected no match", i)
		}
		if report.SuspiciousScore >= 0.05 {
			t.Fatalf("iteration %d: expected suspicious score < 0.05, got %f", i, report.SuspiciousScore)
		}
		if len(report.SuspiciousFiles) != 1 || report.SuspiciousFiles[0] != changed {
			t.Fatalf("iteration %d: expected suspicious files [%s], got %v", i, changed, report.SuspiciousFiles)
		}
	}
}
