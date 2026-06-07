package vulndb

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	_ "modernc.org/sqlite"

	"github.com/sentinel-ai/sentinel/ast-engine/internal/deptree"
	"github.com/sentinel-ai/sentinel/ast-engine/internal/osv"
)

const batchURL = "https://api.osv.dev/v1/querybatch"
const cacheTTL = 24 * time.Hour

// Finding is a single vulnerability matched to a package version.
type Finding struct {
	Package    string
	Version    string
	AdvisoryID string
	Severity   string
	FixedIn    string
}

// Client wraps the OSV client to provide batch scanning with SQLite caching.
type Client struct {
	osv      *osv.Client
	db       *sql.DB
	batchURL string
}

// Option configures a Client.
type Option func(*Client)

// WithDB overrides the default SQLite database.
func WithDB(db *sql.DB) Option {
	return func(c *Client) {
		c.db = db
	}
}

// WithBatchURL overrides the default OSV batch endpoint.
func WithBatchURL(url string) Option {
	return func(c *Client) {
		c.batchURL = url
	}
}

// WithCacheDir overrides the default SQLite cache directory.
func WithCacheDir(dir string) Option {
	return func(c *Client) {
		if c.db == nil {
			cachePath := filepath.Join(dir, "vulndb-cache.sqlite")
			db, err := sql.Open("sqlite", cachePath)
			if err != nil {
				log.Printf("vulndb: open cache %s: %v", cachePath, err)
				return
			}
			if _, err := db.Exec(`
				CREATE TABLE IF NOT EXISTS vuln_cache (
					ecosystem TEXT,
					name TEXT,
					version TEXT,
					response TEXT,
					cached_at INTEGER,
					PRIMARY KEY (ecosystem, name, version)
				)
			`); err != nil {
				db.Close()
				log.Printf("vulndb: create cache table %s: %v", cachePath, err)
				return
			}
			c.db = db
		}
	}
}

// New creates a Client with the default SQLite cache at .localrun/vulndb-cache.sqlite.
func New(osvClient *osv.Client, opts ...Option) (*Client, error) {
	if osvClient == nil {
		osvClient = osv.New()
	}
	c := &Client{
		osv:      osvClient,
		batchURL: batchURL,
	}
	for _, o := range opts {
		o(c)
	}
	if c.db == nil {
		if err := os.MkdirAll(".localrun", 0o750); err != nil {
			return nil, err
		}
		cachePath := filepath.Join(".localrun", "vulndb-cache.sqlite")
		db, err := sql.Open("sqlite", cachePath)
		if err != nil {
			return nil, err
		}
		if _, err := db.Exec(`
			CREATE TABLE IF NOT EXISTS vuln_cache (
				ecosystem TEXT,
				name TEXT,
				version TEXT,
				response TEXT,
				cached_at INTEGER,
				PRIMARY KEY (ecosystem, name, version)
			)
		`); err != nil {
			db.Close()
			return nil, err
		}
		c.db = db
	}
	return c, nil
}

// Close releases the SQLite database.
func (c *Client) Close() error {
	return c.db.Close()
}

// ScanLockfile queries OSV for vulnerabilities in every node of the dependency tree.
func (c *Client) ScanLockfile(tree *deptree.DepTree) ([]Finding, error) {
	if tree == nil || len(tree.Nodes) == 0 {
		return nil, nil
	}

	ctx := context.Background()
	var findings []Finding

	type item struct {
		node  deptree.Node
		index int
	}
	var uncached []item

	for i, node := range tree.Nodes {
		vulns, ok, err := c.lookupCache(ctx, node)
		if err != nil {
			return nil, err
		}
		if ok {
			for _, v := range vulns {
				findings = append(findings, vulnToFinding(node.Name, node.Version, v))
			}
			continue
		}
		uncached = append(uncached, item{node: node, index: i})
	}

	const batchSize = 1000
	for i := 0; i < len(uncached); i += batchSize {
		end := i + batchSize
		if end > len(uncached) {
			end = len(uncached)
		}
		chunk := uncached[i:end]

		queries := make([]query, len(chunk))
		for j, it := range chunk {
			queries[j] = query{
				Package: packageRef{
					Name:      it.node.Name,
					Ecosystem: osvEcosystemName(string(it.node.Ecosystem)),
				},
				Version: it.node.Version,
			}
		}

		results, err := c.queryBatch(ctx, queries)
		if err != nil {
			return nil, err
		}
		if len(results) != len(chunk) {
			return nil, fmt.Errorf("vulndb batch: expected %d results, got %d", len(chunk), len(results))
		}

		for j, res := range results {
			it := chunk[j]
			if err := c.writeCache(ctx, it.node, res.Vulns); err != nil {
				return nil, err
			}
			for _, v := range res.Vulns {
				findings = append(findings, vulnToFinding(it.node.Name, it.node.Version, v))
			}
		}
	}

	return findings, nil
}

func (c *Client) lookupCache(ctx context.Context, node deptree.Node) ([]osvVuln, bool, error) {
	var resp string
	var cachedAt int64
	err := c.db.QueryRowContext(ctx,
		`SELECT response, cached_at FROM vuln_cache WHERE ecosystem = ? AND name = ? AND version = ?`,
		node.Ecosystem, node.Name, node.Version,
	).Scan(&resp, &cachedAt)
	if err == sql.ErrNoRows {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	if time.Since(time.Unix(cachedAt, 0)) > cacheTTL {
		return nil, false, nil
	}
	var vulns []osvVuln
	if err := json.Unmarshal([]byte(resp), &vulns); err != nil {
		return nil, false, err
	}
	return vulns, true, nil
}

func (c *Client) writeCache(ctx context.Context, node deptree.Node, vulns []osvVuln) error {
	data, err := json.Marshal(vulns)
	if err != nil {
		return err
	}
	_, err = c.db.ExecContext(ctx,
		`INSERT OR REPLACE INTO vuln_cache (ecosystem, name, version, response, cached_at) VALUES (?, ?, ?, ?, ?)`,
		node.Ecosystem, node.Name, node.Version, string(data), time.Now().Unix(),
	)
	return err
}

func (c *Client) queryBatch(ctx context.Context, queries []query) ([]result, error) {
	reqBody, err := json.Marshal(batchRequest{Queries: queries})
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.batchURL, bytes.NewReader(reqBody))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := c.osv.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	defer io.Copy(io.Discard, resp.Body)
	if resp.StatusCode >= 300 {
		return nil, fmt.Errorf("vulndb batch: status %s", resp.Status)
	}
	var r batchResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, 10<<20)).Decode(&r); err != nil {
		return nil, err
	}
	return r.Results, nil
}

func vulnToFinding(name, version string, v osvVuln) Finding {
	f := Finding{
		Package:    name,
		Version:    version,
		AdvisoryID: v.ID,
	}
	if len(v.Severity) > 0 {
		if v.Severity[0].Score != "" {
			f.Severity = cvssToSeverity(v.Severity[0].Score)
		} else if v.Severity[0].Type != "" {
			f.Severity = cvssToSeverity(v.Severity[0].Type)
		}
	}
	for _, a := range v.Affected {
		for _, r := range a.Ranges {
			for _, e := range r.Events {
				if e.Fixed != "" {
					f.FixedIn = e.Fixed
					break
				}
			}
			if f.FixedIn != "" {
				break
			}
		}
		if f.FixedIn != "" {
			break
		}
	}
	return f
}

type batchRequest struct {
	Queries []query `json:"queries"`
}

type query struct {
	Package packageRef `json:"package"`
	Version string     `json:"version"`
}

type packageRef struct {
	Name      string `json:"name"`
	Ecosystem string `json:"ecosystem"`
}

type batchResponse struct {
	Results []result `json:"results"`
}

type result struct {
	Vulns []osvVuln `json:"vulns"`
}

type osvVuln struct {
	ID       string         `json:"id"`
	Aliases  []string       `json:"aliases,omitempty"`
	Summary  string         `json:"summary,omitempty"`
	Details  string         `json:"details,omitempty"`
	Severity []severityItem `json:"severity,omitempty"`
	Affected []affectedItem `json:"affected,omitempty"`
}

type severityItem struct {
	Type  string `json:"type"`
	Score string `json:"score"`
}

type affectedItem struct {
	Ranges []rangeItem `json:"ranges,omitempty"`
}

type rangeItem struct {
	Type   string       `json:"type"`
	Events []rangeEvent `json:"events,omitempty"`
}

type rangeEvent struct {
	Introduced string `json:"introduced,omitempty"`
	Fixed      string `json:"fixed,omitempty"`
}

// cvssToSeverity maps a CVSS score or type string to a CycloneDX severity level.
func cvssToSeverity(s string) string {
	s = strings.ToUpper(s)
	switch s {
	case "CRITICAL":
		return "CRITICAL"
	case "HIGH":
		return "HIGH"
	case "MEDIUM":
		return "MEDIUM"
	case "LOW":
		return "LOW"
	case "NONE":
		return "NONE"
	}
	if score, err := strconv.ParseFloat(s, 64); err == nil {
		switch {
		case score >= 9.0:
			return "CRITICAL"
		case score >= 7.0:
			return "HIGH"
		case score >= 4.0:
			return "MEDIUM"
		case score > 0.0:
			return "LOW"
		default:
			return "NONE"
		}
	}
	return s
}

func osvEcosystemName(s string) string {
	switch s {
	case "pypi":
		return "PyPI"
	case "npm":
		return "npm"
	}
	return s
}
