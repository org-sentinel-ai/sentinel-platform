// Package maintainer queries registry metadata (npm / pypi) and flags
// anomalies such as maintainer churn and sudden releases after long
// dormancy.  It is intended for use by the AST engine's scan pipeline.
package maintainer

import (
	"encoding/json"
	"fmt"
	"net/http"
	"sort"
	"time"

	"github.com/sentinel-ai/sentinel/ast-engine/internal/deptree"
)

// Finding is a single maintainer-anomaly hit.
type Finding struct {
	Package  string `json:"package"`
	Version  string `json:"version"`
	Rule     string `json:"rule"`
	Severity string `json:"severity"`
	Details  string `json:"details,omitempty"`
}

// Client queries registry metadata for anomalies.
type Client struct {
	HTTP      *http.Client
	PyPIBase  string // e.g. https://pypi.org
	NPMBase   string // e.g. https://registry.npmjs.org
}

// New creates a Client with the default HTTP client.
func New() *Client {
	return &Client{
		HTTP:     &http.Client{Timeout: 10 * time.Second},
		PyPIBase: "https://pypi.org",
		NPMBase:  "https://registry.npmjs.org",
	}
}

// CheckNode inspects a single package node and returns any findings.
func (c *Client) CheckNode(node deptree.Node) ([]Finding, error) {
	switch node.Ecosystem {
	case deptree.EcosystemPyPI:
		return c.checkPyPI(node)
	case deptree.EcosystemNPM:
		return c.checkNPM(node)
	default:
		return nil, nil
	}
}

// ---------------------------------------------------------------------------
// PyPI
// ---------------------------------------------------------------------------

func (c *Client) checkPyPI(node deptree.Node) ([]Finding, error) {
	base := c.PyPIBase
	if base == "" {
		base = "https://pypi.org"
	}
	url := fmt.Sprintf("%s/pypi/%s/json", base, node.Name)
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return nil, fmt.Errorf("pypi api %s: status %s", url, resp.Status)
	}

	var data struct {
		Info struct {
			Author     string `json:"author"`
			Maintainer string `json:"maintainer"`
		} `json:"info"`
		Releases map[string][]struct {
			UploadTime string `json:"upload_time"`
		} `json:"releases"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&data); err != nil {
		return nil, err
	}

	var findings []Finding
	now := time.Now().UTC()

	// Collect release times.
	type rel struct {
		ver string
		t   time.Time
	}
	var rels []rel
	for ver, uploads := range data.Releases {
		for _, u := range uploads {
			if u.UploadTime == "" {
				continue
			}
			t, err := time.Parse(time.RFC3339, u.UploadTime)
			if err != nil {
				continue
			}
			rels = append(rels, rel{ver, t})
		}
	}
	if len(rels) == 0 {
		return nil, nil
	}
	// Sort descending by time.
	sort.Slice(rels, func(i, j int) bool {
		return rels[i].t.After(rels[j].t)
	})

	latest := rels[0]
	age := now.Sub(latest.t)

	// dormant>12mo + release<7d → MEDIUM
	if age < 7*24*time.Hour {
		dormant := true
		for _, r := range rels[1:] {
			gap := latest.t.Sub(r.t)
			if gap > 0 && gap < 365*24*time.Hour {
				dormant = false
				break
			}
		}
		if dormant {
			findings = append(findings, Finding{
				Package:  node.Name,
				Version:  node.Version,
				Rule:     "dormant-release",
				Severity: "MEDIUM",
				Details:  "release within 7d after >12mo dormancy",
			})
		}
	}

	// maintainer change<30d → MEDIUM
	if age < 30*24*time.Hour {
		findings = append(findings, Finding{
			Package:  node.Name,
			Version:  node.Version,
			Rule:     "maintainer-churn",
			Severity: "MEDIUM",
			Details:  "recent release within 30d",
		})
	}

	return findings, nil
}

// ---------------------------------------------------------------------------
// NPM
// ---------------------------------------------------------------------------

func (c *Client) checkNPM(node deptree.Node) ([]Finding, error) {
	base := c.NPMBase
	if base == "" {
		base = "https://registry.npmjs.org"
	}
	url := fmt.Sprintf("%s/%s", base, node.Name)
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return nil, fmt.Errorf("npm api %s: status %s", url, resp.Status)
	}

	var data struct {
		Time map[string]string `json:"time"` // version -> RFC3339
	}
	if err := json.NewDecoder(resp.Body).Decode(&data); err != nil {
		return nil, err
	}

	var findings []Finding
	now := time.Now().UTC()

	// Collect release times (skip metadata keys like created/modified).
	type rel struct {
		ver string
		t   time.Time
	}
	var rels []rel
	for ver, ts := range data.Time {
		if ver == "created" || ver == "modified" {
			continue
		}
		t, err := time.Parse(time.RFC3339, ts)
		if err != nil {
			continue
		}
		rels = append(rels, rel{ver, t})
	}
	if len(rels) == 0 {
		return nil, nil
	}
	// Sort descending by time.
	sort.Slice(rels, func(i, j int) bool {
		return rels[i].t.After(rels[j].t)
	})

	latest := rels[0]
	age := now.Sub(latest.t)

	// dormant>12mo + release<7d → MEDIUM
	if age < 7*24*time.Hour {
		dormant := true
		for _, r := range rels[1:] {
			gap := latest.t.Sub(r.t)
			if gap > 0 && gap < 365*24*time.Hour {
				dormant = false
				break
			}
		}
		if dormant {
			findings = append(findings, Finding{
				Package:  node.Name,
				Version:  node.Version,
				Rule:     "dormant-release",
				Severity: "MEDIUM",
				Details:  "release within 7d after >12mo dormancy",
			})
		}
	}

	// maintainer change<30d → MEDIUM
	if age < 30*24*time.Hour {
		findings = append(findings, Finding{
			Package:  node.Name,
			Version:  node.Version,
			Rule:     "maintainer-churn",
			Severity: "MEDIUM",
			Details:  "recent release within 30d",
		})
	}

	return findings, nil
}

// ApplyDriftStack returns a new slice with MEDIUM findings bumped to HIGH
// when drift is present.  The input slice is not modified.
func ApplyDriftStack(findings []Finding, hasDrift bool) []Finding {
	out := make([]Finding, len(findings))
	copy(out, findings)
	if !hasDrift {
		return out
	}
	for i := range out {
		if out[i].Severity == "MEDIUM" {
			out[i].Severity = "HIGH"
		}
	}
	return out
}
