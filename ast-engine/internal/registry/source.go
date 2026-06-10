package registry

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/sentinel-ai/sentinel/ast-engine/internal/deptree"
)

// This file resolves a package's upstream VCS repository and fetches the
// source tree at the tag matching a version. Comparing that tree against the
// published artifact (see sir.SourceDivergence) catches the xz-utils shape:
// payload present in the published tarball but absent from the git tag. A
// registry-trusting scanner cannot reproduce this — it only ever sees what
// the registry served.

var githubRepoRe = regexp.MustCompile(`github\.com[:/]+([^/]+)/([^/.]+)`)

// RepoURL returns the upstream GitHub repo URL ("https://github.com/o/r") for
// a package version, or "" if none is discoverable from registry metadata.
func (f *Fetcher) RepoURL(ctx context.Context, node deptree.Node) (string, error) {
	switch node.Ecosystem {
	case deptree.EcosystemPyPI:
		return f.pypiRepoURL(ctx, node)
	case deptree.EcosystemNPM:
		return f.npmRepoURL(ctx, node)
	default:
		return "", fmt.Errorf("unsupported ecosystem: %s", node.Ecosystem)
	}
}

type pypiInfoResponse struct {
	Info struct {
		HomePage    string            `json:"home_page"`
		ProjectURLs map[string]string `json:"project_urls"`
	} `json:"info"`
}

func (f *Fetcher) pypiRepoURL(ctx context.Context, node deptree.Node) (string, error) {
	apiURL := fmt.Sprintf("%s/pypi/%s/%s/json", f.pypiIndexBase(), node.Name, node.Version)
	var pr pypiInfoResponse
	if err := f.getJSON(ctx, apiURL, &pr); err != nil {
		return "", err
	}
	candidates := make([]string, 0, len(pr.Info.ProjectURLs)+1)
	for _, v := range pr.Info.ProjectURLs {
		candidates = append(candidates, v)
	}
	if pr.Info.HomePage != "" {
		candidates = append(candidates, pr.Info.HomePage)
	}
	for _, c := range candidates {
		if u := normalizeGitHubURL(c); u != "" {
			return u, nil
		}
	}
	return "", nil
}

type npmRepoResponse struct {
	Repository repoField            `json:"repository"`
	Versions   map[string]struct {
		Repository repoField `json:"repository"`
	} `json:"versions"`
}

// repoField decodes npm's "repository", which is either a string
// ("github:o/r") or an object ({"type":"git","url":"git+https://..."}).
type repoField struct {
	URL string
}

func (r *repoField) UnmarshalJSON(b []byte) error {
	s := strings.TrimSpace(string(b))
	if s == "null" || s == "" {
		return nil
	}
	if s[0] == '"' {
		r.URL = strings.Trim(s, `"`)
		return nil
	}
	var obj struct {
		URL string `json:"url"`
	}
	if err := json.Unmarshal(b, &obj); err != nil {
		return err
	}
	r.URL = obj.URL
	return nil
}

func (f *Fetcher) npmRepoURL(ctx context.Context, node deptree.Node) (string, error) {
	apiURL := fmt.Sprintf("%s/%s", f.npmIndexBase(), node.Name)
	var nr npmRepoResponse
	if err := f.getJSON(ctx, apiURL, &nr); err != nil {
		return "", err
	}
	// Prefer the version-specific repository, fall back to the package one.
	if v, ok := nr.Versions[node.Version]; ok {
		if u := normalizeGitHubURL(v.Repository.URL); u != "" {
			return u, nil
		}
	}
	if u := normalizeGitHubURL(nr.Repository.URL); u != "" {
		return u, nil
	}
	return "", nil
}

// normalizeGitHubURL collapses npm/PyPI repository forms (git+https://,
// git@github.com:, github:o/r, ssh://, trailing .git) to a canonical
// https://github.com/owner/repo, or "" for non-GitHub hosts.
func normalizeGitHubURL(raw string) string {
	if raw == "" {
		return ""
	}
	if strings.HasPrefix(raw, "github:") {
		return "https://github.com/" + strings.TrimPrefix(raw, "github:")
	}
	m := githubRepoRe.FindStringSubmatch(raw)
	if m == nil {
		return ""
	}
	return fmt.Sprintf("https://github.com/%s/%s", m[1], m[2])
}

// FetchGitTag fetches + unpacks the GitHub source archive at the tag matching
// node.Version into the cache, returning the dir. It tries the common tag
// conventions (1.2.3, v1.2.3, release-1.2.3). Returns ("", nil) when the repo
// host is unsupported or no tag archive is found — callers treat empty as
// "no baseline available", not an error.
func (f *Fetcher) FetchGitTag(ctx context.Context, node deptree.Node, repoURL string) (string, error) {
	m := githubRepoRe.FindStringSubmatch(repoURL)
	if m == nil {
		return "", nil
	}
	owner, repo := m[1], m[2]
	dir := filepath.Join(f.CacheDir, "gittag", owner+"__"+repo, node.Version)
	if _, err := os.Stat(filepath.Join(dir, ".sentinel-fetched")); err == nil {
		return dir, nil
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", err
	}
	for _, tag := range tagCandidates(node.Version) {
		archiveURL := fmt.Sprintf("%s/%s/%s/archive/refs/tags/%s.tar.gz",
			f.githubArchiveBase(), owner, repo, tag)
		if err := f.downloadAndUnpack(ctx, archiveURL, tag+".tar.gz", dir); err == nil {
			_ = os.WriteFile(filepath.Join(dir, ".sentinel-fetched"), []byte(tag), 0o644)
			return dir, nil
		}
	}
	return "", nil
}

func tagCandidates(version string) []string {
	v := strings.TrimPrefix(version, "v")
	return []string{v, "v" + v, "release-" + v}
}
