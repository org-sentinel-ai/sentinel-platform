package vulndb

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/sentinel-ai/sentinel/ast-engine/internal/deptree"
	"github.com/sentinel-ai/sentinel/ast-engine/internal/osv"
)

func mockOSVServer(t *testing.T, roundtrips *int) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		*roundtrips++
		var req batchRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Fatalf("decode batch request: %v", err)
		}
		var resp batchResponse
		for _, q := range req.Queries {
			if q.Package.Name == "vulnerable-pkg" && q.Version == "1.0.0" {
				resp.Results = append(resp.Results, result{
					Vulns: []osvVuln{
						{
							ID: "GHSA-1234-5678",
							Severity: []severityItem{
								{Type: "CVSS_V3", Score: "9.8"},
							},
							Affected: []affectedItem{
								{Ranges: []rangeItem{{Events: []rangeEvent{{Fixed: "1.0.1"}}}}},
							},
						},
					},
				})
			} else {
				resp.Results = append(resp.Results, result{Vulns: nil})
			}
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(resp)
	}))
}

func TestKnownVulnerable(t *testing.T) {
	var roundtrips int
	srv := mockOSVServer(t, &roundtrips)
	defer srv.Close()

	osvClient := osv.New()
	osvClient.HTTP = srv.Client()
	client, err := New(osvClient, WithBatchURL(srv.URL), WithCacheDir(t.TempDir()))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer client.Close()

	tree := &deptree.DepTree{
		Nodes: []deptree.Node{
			{Ecosystem: deptree.EcosystemPyPI, Name: "vulnerable-pkg", Version: "1.0.0"},
		},
	}
	findings, err := client.ScanLockfile(tree)
	if err != nil {
		t.Fatalf("ScanLockfile: %v", err)
	}
	if len(findings) != 1 {
		t.Fatalf("expected 1 finding, got %d", len(findings))
	}
	f := findings[0]
	if f.Package != "vulnerable-pkg" || f.Version != "1.0.0" {
		t.Fatalf("unexpected finding: %+v", f)
	}
	if f.AdvisoryID != "GHSA-1234-5678" {
		t.Fatalf("expected advisory GHSA-1234-5678, got %s", f.AdvisoryID)
	}
	if f.Severity != "CRITICAL" {
		t.Fatalf("expected severity CRITICAL (mapped from CVSS 9.8), got %s", f.Severity)
	}
	if f.FixedIn != "1.0.1" {
		t.Fatalf("expected fixed in 1.0.1, got %s", f.FixedIn)
	}
	if roundtrips != 1 {
		t.Fatalf("expected 1 roundtrip, got %d", roundtrips)
	}
}

func TestCleanPackage(t *testing.T) {
	var roundtrips int
	srv := mockOSVServer(t, &roundtrips)
	defer srv.Close()

	osvClient := osv.New()
	osvClient.HTTP = srv.Client()
	client, err := New(osvClient, WithBatchURL(srv.URL), WithCacheDir(t.TempDir()))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer client.Close()

	tree := &deptree.DepTree{
		Nodes: []deptree.Node{
			{Ecosystem: deptree.EcosystemPyPI, Name: "clean-pkg", Version: "2.0.0"},
		},
	}
	findings, err := client.ScanLockfile(tree)
	if err != nil {
		t.Fatalf("ScanLockfile: %v", err)
	}
	if len(findings) != 0 {
		t.Fatalf("expected 0 findings, got %d", len(findings))
	}
	if roundtrips != 1 {
		t.Fatalf("expected 1 roundtrip, got %d", roundtrips)
	}
}

func TestBatchQuerySingleRoundtrip(t *testing.T) {
	var roundtrips int
	srv := mockOSVServer(t, &roundtrips)
	defer srv.Close()

	osvClient := osv.New()
	osvClient.HTTP = srv.Client()
	client, err := New(osvClient, WithBatchURL(srv.URL), WithCacheDir(t.TempDir()))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer client.Close()

	tree := &deptree.DepTree{
		Nodes: []deptree.Node{
			{Ecosystem: deptree.EcosystemPyPI, Name: "vulnerable-pkg", Version: "1.0.0"},
			{Ecosystem: deptree.EcosystemPyPI, Name: "clean-pkg", Version: "2.0.0"},
			{Ecosystem: deptree.EcosystemNPM, Name: "another-clean", Version: "3.0.0"},
		},
	}
	findings, err := client.ScanLockfile(tree)
	if err != nil {
		t.Fatalf("ScanLockfile: %v", err)
	}
	if len(findings) != 1 {
		t.Fatalf("expected 1 finding, got %d", len(findings))
	}
	if roundtrips != 1 {
		t.Fatalf("expected 1 roundtrip for 3 packages, got %d", roundtrips)
	}
}

func TestCacheTTLHonored(t *testing.T) {
	var roundtrips int
	srv := mockOSVServer(t, &roundtrips)
	defer srv.Close()

	osvClient := osv.New()
	osvClient.HTTP = srv.Client()
	client, err := New(osvClient, WithBatchURL(srv.URL), WithCacheDir(t.TempDir()))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer client.Close()

	tree := &deptree.DepTree{
		Nodes: []deptree.Node{
			{Ecosystem: deptree.EcosystemPyPI, Name: "vulnerable-pkg", Version: "1.0.0"},
		},
	}
	_, err = client.ScanLockfile(tree)
	if err != nil {
		t.Fatalf("first scan: %v", err)
	}
	if roundtrips != 1 {
		t.Fatalf("expected 1 roundtrip after first scan, got %d", roundtrips)
	}

	// Second scan should hit cache and skip the network.
	_, err = client.ScanLockfile(tree)
	if err != nil {
		t.Fatalf("second scan: %v", err)
	}
	if roundtrips != 1 {
		t.Fatalf("expected still 1 roundtrip after cached scan, got %d", roundtrips)
	}
}

func TestCacheExpired(t *testing.T) {
	var roundtrips int
	srv := mockOSVServer(t, &roundtrips)
	defer srv.Close()

	osvClient := osv.New()
	osvClient.HTTP = srv.Client()
	client, err := New(osvClient, WithBatchURL(srv.URL), WithCacheDir(t.TempDir()))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer client.Close()

	node := deptree.Node{Ecosystem: deptree.EcosystemPyPI, Name: "vulnerable-pkg", Version: "1.0.0"}
	// Manually write a stale cache entry.
	_, err = client.db.ExecContext(context.Background(),
		`INSERT OR REPLACE INTO vuln_cache (ecosystem, name, version, response, cached_at) VALUES (?, ?, ?, ?, ?)`,
		node.Ecosystem, node.Name, node.Version, "[]", time.Now().Add(-48*time.Hour).Unix(),
	)
	if err != nil {
		t.Fatalf("seed stale cache: %v", err)
	}

	tree := &deptree.DepTree{Nodes: []deptree.Node{node}}
	findings, err := client.ScanLockfile(tree)
	if err != nil {
		t.Fatalf("scan with stale cache: %v", err)
	}
	if len(findings) != 1 {
		t.Fatalf("expected 1 finding after cache expiry, got %d", len(findings))
	}
	if roundtrips != 1 {
		t.Fatalf("expected 1 roundtrip after cache expiry, got %d", roundtrips)
	}
}
