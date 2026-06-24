// Package registry fetches package source tarballs / wheels / module
// zips / source jars / crates from PyPI, npm, the Go module proxy, Maven
// Central, and crates.io, unpacking them into a local cache directory so
// the capability classifier can scan them.
package registry

import (
	"archive/tar"
	"archive/zip"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/sentinel-ai/sentinel/ast-engine/internal/deptree"
)

// Fetcher knows how to pull + unpack a package from each supported
// ecosystem into a cache directory.
type Fetcher struct {
	CacheDir string
	HTTP     *http.Client
	// IndexBasePyPI / IndexBaseNPM let tests point version-index lookups
	// at a local server; empty means the public registry.
	IndexBasePyPI string
	IndexBaseNPM  string
	// GitHubArchiveBase lets tests point git-tag archive fetches at a local
	// server; empty means https://github.com.
	GitHubArchiveBase string
}

func (f *Fetcher) githubArchiveBase() string {
	if f.GitHubArchiveBase != "" {
		return f.GitHubArchiveBase
	}
	return "https://github.com"
}

func (f *Fetcher) pypiIndexBase() string {
	if f.IndexBasePyPI != "" {
		return f.IndexBasePyPI
	}
	return "https://pypi.org"
}

func (f *Fetcher) npmIndexBase() string {
	if f.IndexBaseNPM != "" {
		return f.IndexBaseNPM
	}
	return "https://registry.npmjs.org"
}

// NewFetcher returns a Fetcher with a sensible default HTTP client and
// the cache directory created if necessary.
func NewFetcher(cacheDir string) (*Fetcher, error) {
	if cacheDir == "" {
		cacheDir = os.Getenv("AST_CACHE_DIR")
		if cacheDir == "" {
			cacheDir = "/var/cache/sentinel/ast"
		}
	}
	if err := os.MkdirAll(cacheDir, 0o755); err != nil {
		return nil, fmt.Errorf("create cache dir %q: %w", cacheDir, err)
	}
	return &Fetcher{
		CacheDir: cacheDir,
		HTTP:     &http.Client{Timeout: 30 * time.Second},
	}, nil
}

// PackageDir returns the cache-directory path for a given node (created
// if needed) without performing any fetch.
func (f *Fetcher) PackageDir(node deptree.Node) string {
	safe := strings.ReplaceAll(node.Name, "/", "__")
	return filepath.Join(f.CacheDir, string(node.Ecosystem), safe, node.Version)
}

// Fetch downloads + unpacks the package source.  If it already exists
// in the cache, the on-disk path is returned without a network call.
func (f *Fetcher) Fetch(ctx context.Context, node deptree.Node) (string, error) {
	dir := f.PackageDir(node)
	// Cache hit if marker file exists.
	if _, err := os.Stat(filepath.Join(dir, ".sentinel-fetched")); err == nil {
		return dir, nil
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", err
	}

	switch node.Ecosystem {
	case deptree.EcosystemPyPI:
		if err := f.fetchPyPI(ctx, node, dir); err != nil {
			return "", err
		}
	case deptree.EcosystemNPM:
		if err := f.fetchNPM(ctx, node, dir); err != nil {
			return "", err
		}
	case deptree.EcosystemGoMod:
		if err := f.fetchGoMod(ctx, node, dir); err != nil {
			return "", err
		}
	case deptree.EcosystemMaven:
		if err := f.fetchMaven(ctx, node, dir); err != nil {
			return "", err
		}
	case deptree.EcosystemCargo:
		if err := f.fetchCargo(ctx, node, dir); err != nil {
			return "", err
		}
	default:
		return "", fmt.Errorf("unsupported ecosystem: %s", node.Ecosystem)
	}

	// Mark fetched.
	if err := os.WriteFile(filepath.Join(dir, ".sentinel-fetched"), []byte(time.Now().UTC().Format(time.RFC3339)), 0o644); err != nil {
		return "", err
	}
	return dir, nil
}

// ---------------------------------------------------------------------------
// Version resolution (for capability-drift baselines)
// ---------------------------------------------------------------------------

// PreviousVersion resolves the published version immediately preceding
// node.Version by upload time — the baseline a capability-drift scan diffs
// against. Returns ("", nil) when node.Version is the first release (nothing
// to diff), so callers can treat empty as "skip, not an error".
func (f *Fetcher) PreviousVersion(ctx context.Context, node deptree.Node) (string, error) {
	var (
		times map[string]time.Time
		err   error
	)
	switch node.Ecosystem {
	case deptree.EcosystemPyPI:
		times, err = f.pypiVersionTimes(ctx, node.Name)
	case deptree.EcosystemNPM:
		times, err = f.npmVersionTimes(ctx, node.Name)
	default:
		return "", fmt.Errorf("unsupported ecosystem: %s", node.Ecosystem)
	}
	if err != nil {
		return "", err
	}
	target, ok := times[node.Version]
	if !ok {
		return "", fmt.Errorf("version %s not in index for %s", node.Version, node.Name)
	}
	best := ""
	var bestTime time.Time
	for v, t := range times {
		if v == node.Version {
			continue
		}
		if t.Before(target) && t.After(bestTime) {
			best, bestTime = v, t
		}
	}
	return best, nil
}

func (f *Fetcher) getJSON(ctx context.Context, apiURL string, v interface{}) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, apiURL, nil)
	if err != nil {
		return err
	}
	resp, err := f.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("registry %s: status %s", apiURL, resp.Status)
	}
	return json.NewDecoder(resp.Body).Decode(v)
}

type pypiIndexResponse struct {
	Releases map[string][]struct {
		UploadTime string `json:"upload_time_iso_8601"`
	} `json:"releases"`
}

func (f *Fetcher) pypiVersionTimes(ctx context.Context, name string) (map[string]time.Time, error) {
	apiURL := fmt.Sprintf("%s/pypi/%s/json", f.pypiIndexBase(), url.PathEscape(name))
	var pr pypiIndexResponse
	if err := f.getJSON(ctx, apiURL, &pr); err != nil {
		return nil, err
	}
	out := make(map[string]time.Time, len(pr.Releases))
	for ver, files := range pr.Releases {
		var earliest time.Time
		for _, fl := range files {
			if fl.UploadTime == "" {
				continue
			}
			t, err := time.Parse(time.RFC3339, fl.UploadTime)
			if err != nil {
				continue
			}
			if earliest.IsZero() || t.Before(earliest) {
				earliest = t
			}
		}
		if !earliest.IsZero() {
			out[ver] = earliest
		}
	}
	return out, nil
}

type npmIndexResponse struct {
	Time map[string]string `json:"time"`
}

func (f *Fetcher) npmVersionTimes(ctx context.Context, name string) (map[string]time.Time, error) {
	apiURL := fmt.Sprintf("%s/%s", f.npmIndexBase(), url.PathEscape(name))
	var nr npmIndexResponse
	if err := f.getJSON(ctx, apiURL, &nr); err != nil {
		return nil, err
	}
	out := make(map[string]time.Time, len(nr.Time))
	for ver, ts := range nr.Time {
		if ver == "created" || ver == "modified" {
			continue
		}
		t, err := time.Parse(time.RFC3339, ts)
		if err != nil {
			continue
		}
		out[ver] = t
	}
	return out, nil
}

// ---------------------------------------------------------------------------
// PyPI
// ---------------------------------------------------------------------------

type pypiResponse struct {
	URLs []pypiURL `json:"urls"`
}
type pypiURL struct {
	URL         string `json:"url"`
	PackageType string `json:"packagetype"`
	Filename    string `json:"filename"`
}

func (f *Fetcher) fetchPyPI(ctx context.Context, node deptree.Node, dir string) error {
	tarballURL := node.ResolvedURL
	filename := ""
	if tarballURL == "" {
		// Resolve via PyPI JSON API.
		apiURL := fmt.Sprintf("https://pypi.org/pypi/%s/%s/json", url.PathEscape(node.Name), url.PathEscape(node.Version))
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, apiURL, nil)
		resp, err := f.HTTP.Do(req)
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		if resp.StatusCode >= 300 {
			return fmt.Errorf("pypi api %s: status %s", apiURL, resp.Status)
		}
		var pr pypiResponse
		if err := json.NewDecoder(resp.Body).Decode(&pr); err != nil {
			return err
		}
		// Prefer sdist; fall back to first wheel.
		for _, u := range pr.URLs {
			if u.PackageType == "sdist" {
				tarballURL, filename = u.URL, u.Filename
				break
			}
		}
		if tarballURL == "" && len(pr.URLs) > 0 {
			tarballURL, filename = pr.URLs[0].URL, pr.URLs[0].Filename
		}
	} else {
		filename = filepath.Base(tarballURL)
	}
	if tarballURL == "" {
		return errors.New("pypi: no downloadable artifact")
	}
	return f.downloadAndUnpack(ctx, tarballURL, filename, dir)
}

// ---------------------------------------------------------------------------
// NPM
// ---------------------------------------------------------------------------

func (f *Fetcher) fetchNPM(ctx context.Context, node deptree.Node, dir string) error {
	tarballURL := node.ResolvedURL
	if tarballURL == "" {
		// Derive: registry.npmjs.org/<name>/-/<basename>-<ver>.tgz
		base := node.Name
		if i := strings.LastIndex(base, "/"); i >= 0 {
			base = base[i+1:]
		}
		tarballURL = fmt.Sprintf("https://registry.npmjs.org/%s/-/%s-%s.tgz",
			node.Name, base, node.Version)
	}
	return f.downloadAndUnpack(ctx, tarballURL, filepath.Base(tarballURL), dir)
}

// ---------------------------------------------------------------------------
// Go modules (proxy.golang.org)
// ---------------------------------------------------------------------------

// fetchGoMod pulls a module zip from the Go module proxy.  The proxy serves
// a standard zip whose entries are prefixed with <module>@<version>/, which
// the generic zip unpacker handles transparently.  Module path + version
// must be lowercase-escaped per the proxy protocol (golang.org/ref/mod).
func (f *Fetcher) fetchGoMod(ctx context.Context, node deptree.Node, dir string) error {
	zipURL := node.ResolvedURL
	if zipURL == "" {
		base := os.Getenv("GOPROXY")
		if base == "" || base == "direct" || base == "off" {
			base = "https://proxy.golang.org"
		}
		// GOPROXY may be a comma-separated list; take the first https entry.
		if i := strings.IndexByte(base, ','); i >= 0 {
			base = base[:i]
		}
		zipURL = fmt.Sprintf("%s/%s/@v/%s.zip",
			strings.TrimRight(base, "/"), goProxyEscape(node.Name), goProxyEscape(node.Version))
	}
	return f.downloadAndUnpack(ctx, zipURL, "module.zip", dir)
}

// goProxyEscape lowercases uppercase letters as !<lower> per the module
// proxy escaping rules so case-sensitive module paths resolve correctly.
func goProxyEscape(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r >= 'A' && r <= 'Z' {
			b.WriteByte('!')
			b.WriteRune(r + ('a' - 'A'))
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

// ---------------------------------------------------------------------------
// Maven Central
// ---------------------------------------------------------------------------

// fetchMaven pulls the -sources.jar (a zip of .java files) from Maven
// Central.  The node Name is expected as "groupId:artifactId"; the groupId
// dots become path segments per the Central layout.
func (f *Fetcher) fetchMaven(ctx context.Context, node deptree.Node, dir string) error {
	jarURL := node.ResolvedURL
	if jarURL == "" {
		group, artifact, ok := strings.Cut(node.Name, ":")
		if !ok {
			return fmt.Errorf("maven: name %q must be groupId:artifactId", node.Name)
		}
		groupPath := strings.ReplaceAll(group, ".", "/")
		jarURL = fmt.Sprintf("https://repo1.maven.org/maven2/%s/%s/%s/%s-%s-sources.jar",
			groupPath, artifact, node.Version, artifact, node.Version)
	}
	return f.downloadAndUnpack(ctx, jarURL, "sources.jar", dir)
}

// ---------------------------------------------------------------------------
// crates.io
// ---------------------------------------------------------------------------

// fetchCargo pulls the .crate tarball (a gzipped tar of the crate source)
// from the crates.io static CDN.
func (f *Fetcher) fetchCargo(ctx context.Context, node deptree.Node, dir string) error {
	crateURL := node.ResolvedURL
	if crateURL == "" {
		crateURL = fmt.Sprintf("https://crates.io/api/v1/crates/%s/%s/download",
			url.PathEscape(node.Name), url.PathEscape(node.Version))
	}
	return f.downloadAndUnpack(ctx, crateURL, fmt.Sprintf("%s-%s.crate.tar.gz", node.Name, node.Version), dir)
}

// ---------------------------------------------------------------------------
// Generic unpacker
// ---------------------------------------------------------------------------

func (f *Fetcher) downloadAndUnpack(ctx context.Context, url, filename, dir string) error {
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	resp, err := f.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("download %s: status %s", url, resp.Status)
	}

	lower := strings.ToLower(filename)
	switch {
	case strings.HasSuffix(lower, ".whl"), strings.HasSuffix(lower, ".zip"):
		return unpackZip(resp.Body, dir)
	case strings.HasSuffix(lower, ".tar.gz"), strings.HasSuffix(lower, ".tgz"), strings.HasSuffix(lower, ".tar"):
		return unpackTarGz(resp.Body, dir)
	default:
		// Heuristic fallback: try gz, then zip.
		// Read into a temp file first since we need a seekable buffer for zip.
		tmp, err := os.CreateTemp("", "sentinel-pkg-*")
		if err != nil {
			return err
		}
		defer os.Remove(tmp.Name())
		if _, err := io.Copy(tmp, resp.Body); err != nil {
			return err
		}
		if _, err := tmp.Seek(0, io.SeekStart); err != nil {
			return err
		}
		if err := unpackTarGz(tmp, dir); err == nil {
			return nil
		}
		if _, err := tmp.Seek(0, io.SeekStart); err != nil {
			return err
		}
		info, _ := tmp.Stat()
		return unpackZipReader(tmp, info.Size(), dir)
	}
}

func unpackTarGz(r io.Reader, dst string) error {
	gz, err := gzip.NewReader(r)
	if err != nil {
		return err
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	return walkTar(tr, dst)
}

func walkTar(tr *tar.Reader, dst string) error {
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		// Defang path traversal.
		clean := filepath.Clean(hdr.Name)
		if strings.HasPrefix(clean, "..") || strings.Contains(clean, "..") {
			continue
		}
		target := filepath.Join(dst, clean)
		switch hdr.Typeflag {
		case tar.TypeDir:
			_ = os.MkdirAll(target, 0o755)
		case tar.TypeReg, tar.TypeRegA:
			if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
				return err
			}
			f, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
			if err != nil {
				return err
			}
			// Limit individual files to 8 MiB to avoid zip-bomb DoS.
			if _, err := io.Copy(f, io.LimitReader(tr, 8<<20)); err != nil {
				f.Close()
				return err
			}
			f.Close()
		}
	}
}

func unpackZip(r io.Reader, dst string) error {
	tmp, err := os.CreateTemp("", "sentinel-zip-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := io.Copy(tmp, r); err != nil {
		return err
	}
	info, _ := tmp.Stat()
	return unpackZipReader(tmp, info.Size(), dst)
}

func unpackZipReader(ra io.ReaderAt, size int64, dst string) error {
	zr, err := zip.NewReader(ra, size)
	if err != nil {
		return err
	}
	for _, zf := range zr.File {
		clean := filepath.Clean(zf.Name)
		if strings.HasPrefix(clean, "..") || strings.Contains(clean, "..") {
			continue
		}
		target := filepath.Join(dst, clean)
		if zf.FileInfo().IsDir() {
			_ = os.MkdirAll(target, 0o755)
			continue
		}
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			return err
		}
		src, err := zf.Open()
		if err != nil {
			return err
		}
		out, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
		if err != nil {
			src.Close()
			return err
		}
		if _, err := io.Copy(out, io.LimitReader(src, 8<<20)); err != nil {
			src.Close()
			out.Close()
			return err
		}
		src.Close()
		out.Close()
	}
	return nil
}
