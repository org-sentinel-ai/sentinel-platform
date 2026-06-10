package registry

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/sentinel-ai/sentinel/ast-engine/internal/deptree"
)

func TestNormalizeGitHubURL(t *testing.T) {
	cases := map[string]string{
		"git+https://github.com/owner/repo.git":  "https://github.com/owner/repo",
		"https://github.com/owner/repo":          "https://github.com/owner/repo",
		"git@github.com:owner/repo.git":          "https://github.com/owner/repo",
		"github:owner/repo":                      "https://github.com/owner/repo",
		"git://github.com/owner/repo.git":        "https://github.com/owner/repo",
		"https://gitlab.com/owner/repo":          "",
		"https://example.com/not/github":         "",
		"":                                       "",
	}
	for in, want := range cases {
		if got := normalizeGitHubURL(in); got != want {
			t.Errorf("normalizeGitHubURL(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestPyPIRepoURL(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, `{"info":{"home_page":"https://example.com","project_urls":{"Source":"https://github.com/psf/requests","Docs":"https://example.com/docs"}}}`)
	}))
	defer srv.Close()

	f := &Fetcher{HTTP: srv.Client(), IndexBasePyPI: srv.URL}
	got, err := f.RepoURL(context.Background(),
		deptree.Node{Ecosystem: deptree.EcosystemPyPI, Name: "requests", Version: "2.0.0"})
	if err != nil {
		t.Fatal(err)
	}
	if got != "https://github.com/psf/requests" {
		t.Fatalf("got %q", got)
	}
}

func TestNPMRepoURL(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, `{"repository":{"type":"git","url":"git+https://github.com/lodash/lodash.git"},"versions":{"4.17.21":{"repository":"github:lodash/lodash"}}}`)
	}))
	defer srv.Close()

	f := &Fetcher{HTTP: srv.Client(), IndexBaseNPM: srv.URL}
	got, err := f.RepoURL(context.Background(),
		deptree.Node{Ecosystem: deptree.EcosystemNPM, Name: "lodash", Version: "4.17.21"})
	if err != nil {
		t.Fatal(err)
	}
	if got != "https://github.com/lodash/lodash" {
		t.Fatalf("got %q", got)
	}
}

func TestFetchGitTag(t *testing.T) {
	// Serve a tar.gz at the v-prefixed tag path; 404 everything else so the
	// candidate fallback (1.0.0 -> v1.0.0) is exercised.
	archive := makeTarGz(t, map[string]string{"repo-1.0.0/main.go": "package main\n"})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/owner/repo/archive/refs/tags/v1.0.0.tar.gz" {
			w.Write(archive)
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()

	f := &Fetcher{HTTP: srv.Client(), CacheDir: t.TempDir(), GitHubArchiveBase: srv.URL}
	dir, err := f.FetchGitTag(context.Background(),
		deptree.Node{Ecosystem: deptree.EcosystemNPM, Name: "repo", Version: "1.0.0"},
		"https://github.com/owner/repo")
	if err != nil {
		t.Fatal(err)
	}
	if dir == "" {
		t.Fatal("expected a fetched dir")
	}
	if _, err := os.Stat(filepath.Join(dir, "repo-1.0.0", "main.go")); err != nil {
		t.Fatalf("unpacked archive missing main.go: %v", err)
	}
}

func TestFetchGitTagNoTag(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.NotFound(w, r)
	}))
	defer srv.Close()
	f := &Fetcher{HTTP: srv.Client(), CacheDir: t.TempDir(), GitHubArchiveBase: srv.URL}
	dir, err := f.FetchGitTag(context.Background(),
		deptree.Node{Ecosystem: deptree.EcosystemNPM, Name: "repo", Version: "9.9.9"},
		"https://github.com/owner/repo")
	if err != nil {
		t.Fatal(err)
	}
	if dir != "" {
		t.Fatalf("no tag should yield empty dir, got %q", dir)
	}
}

func makeTarGz(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for name, content := range files {
		if err := tw.WriteHeader(&tar.Header{
			Name: name, Mode: 0o644, Size: int64(len(content)), Typeflag: tar.TypeReg,
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(content)); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}
