// Package registry fetches package source tarballs / wheels from
// PyPI / npm and unpacks them into a local cache directory so the
// capability classifier can scan them.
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
// PyPI
// ---------------------------------------------------------------------------

type pypiResponse struct {
	URLs []pypiURL `json:"urls"`
}
type pypiURL struct {
	URL        string `json:"url"`
	PackageType string `json:"packagetype"`
	Filename   string `json:"filename"`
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
