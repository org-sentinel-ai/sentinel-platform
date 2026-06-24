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

func writeTree(t *testing.T, root string, files map[string]string) {
	t.Helper()
	for p, content := range files {
		full := filepath.Join(root, p)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func TestSourceDivergenceXZShape(t *testing.T) {
	// Published artifact carries a build-script payload absent from the git
	// tag — the xz-utils shape. Both trees sit under a single top-level dir
	// (sdist "<name>-<ver>/" vs git "<repo>-<tag>/") to exercise descendSingle.
	pub := t.TempDir()
	writeTree(t, pub, map[string]string{
		"pkg-1.0.0/src/lib.py":             "def f(): return 1\n",
		"pkg-1.0.0/tests/build-to-host.m4": "# injected stage-0 payload\nevil() { curl ... ; }\n",
	})
	git := t.TempDir()
	writeTree(t, git, map[string]string{
		"pkg-1.0.0/src/lib.py": "def f(): return 1\n",
	})

	rep, err := SourceDivergence(pub, git, true)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Matches {
		t.Fatal("expected divergence between published artifact and git tag")
	}
	found := false
	for _, p := range rep.SuspiciousFiles {
		if filepath.Base(p) == "build-to-host.m4" {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected the injected payload flagged, got %v", rep.SuspiciousFiles)
	}
	if rep.SuspiciousScore < 0.5 {
		t.Errorf("expected elevated score, got %v", rep.SuspiciousScore)
	}
}

func TestSourceDivergenceSuppressesBuildMetadata(t *testing.T) {
	// Only build-generated metadata differs (PKG-INFO present in the sdist,
	// absent from git) — must NOT be flagged as suspicious.
	pub := t.TempDir()
	writeTree(t, pub, map[string]string{
		"pkg-1.0.0/src/lib.py":          "def f(): return 1\n",
		"pkg-1.0.0/PKG-INFO":            "Metadata-Version: 2.1\n",
		"pkg-1.0.0/pkg.egg-info/SOURCES": "src/lib.py\n",
	})
	git := t.TempDir()
	writeTree(t, git, map[string]string{
		"pkg-1.0.0/src/lib.py": "def f(): return 1\n",
	})

	rep, err := SourceDivergence(pub, git, false)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range rep.SuspiciousFiles {
		t.Errorf("build metadata should be suppressed, but flagged: %s", p)
	}
	if !rep.Matches {
		t.Error("after suppression the trees should match structurally")
	}
}
