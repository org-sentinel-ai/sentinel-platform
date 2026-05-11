// Package osv wraps the OSV.dev REST API for vulnerability lookups.
package osv

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"time"
)

const apiURL = "https://api.osv.dev/v1/query"

// Vuln is a slim subset of the OSV record we care about.
type Vuln struct {
	ID       string   `json:"id"`
	Aliases  []string `json:"aliases,omitempty"`
	Summary  string   `json:"summary,omitempty"`
	Details  string   `json:"details,omitempty"`
	Severity string   `json:"severity_label,omitempty"`
}

// Response is OSV's wrapper.
type Response struct {
	Vulns []Vuln `json:"vulns"`
}

// Client is a tiny OSV client.
type Client struct {
	HTTP *http.Client
}

// New returns a default-configured Client.
func New() *Client {
	return &Client{HTTP: &http.Client{Timeout: 10 * time.Second}}
}

// Query asks OSV whether the given package@version has known vulns.
// Ecosystem is one of "PyPI" or "npm" per OSV convention.
func (c *Client) Query(ctx context.Context, ecosystem, name, version string) ([]Vuln, error) {
	body, _ := json.Marshal(map[string]any{
		"package": map[string]string{
			"name":      name,
			"ecosystem": osvEcosystemName(ecosystem),
		},
		"version": version,
	})
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, apiURL, bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return nil, fmt.Errorf("osv.query: status %s", resp.Status)
	}
	var r Response
	if err := json.NewDecoder(resp.Body).Decode(&r); err != nil {
		return nil, err
	}
	return r.Vulns, nil
}

// osvEcosystemName maps our internal short names to OSV's canonical
// ecosystem strings.
func osvEcosystemName(s string) string {
	switch s {
	case "pypi":
		return "PyPI"
	case "npm":
		return "npm"
	}
	return s
}
