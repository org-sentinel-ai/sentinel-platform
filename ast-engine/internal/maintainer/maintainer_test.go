package maintainer

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/sentinel-ai/sentinel/ast-engine/internal/deptree"
)

func TestCheckNodePyPIDormantRelease(t *testing.T) {
	now := time.Now().UTC()
	old := now.AddDate(-2, 0, 0).Format(time.RFC3339)
	recent := now.AddDate(0, 0, -3).Format(time.RFC3339)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/pypi/dormant-pkg/json" {
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		fmt.Fprintf(w, `{
			"info": {"author": "Alice", "maintainer": "Alice"},
			"releases": {
				"1.0.0": [{"upload_time": %q}],
				"2.0.0": [{"upload_time": %q}]
			}
		}`, old, recent)
	}))
	defer srv.Close()

	c := New()
	c.PyPIBase = srv.URL
	c.HTTP = srv.Client()

	findings, err := c.CheckNode(deptree.Node{Ecosystem: deptree.EcosystemPyPI, Name: "dormant-pkg", Version: "2.0.0"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	var foundDormant, foundChurn bool
	for _, f := range findings {
		if f.Rule == "dormant-release" && f.Severity == "MEDIUM" {
			foundDormant = true
		}
		if f.Rule == "maintainer-churn" && f.Severity == "MEDIUM" {
			foundChurn = true
		}
	}
	if !foundDormant {
		t.Errorf("expected dormant-release finding, got %+v", findings)
	}
	if !foundChurn {
		t.Errorf("expected maintainer-churn finding, got %+v", findings)
	}
}

func TestCheckNodeNPM_DormantRelease(t *testing.T) {
	now := time.Now().UTC()
	old := now.AddDate(-2, 0, 0).Format(time.RFC3339)
	recent := now.AddDate(0, 0, -3).Format(time.RFC3339)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/dormant-npm" {
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		fmt.Fprintf(w, `{
			"time": {
				"created": %q,
				"modified": %q,
				"1.0.0": %q,
				"2.0.0": %q
			}
		}`, old, recent, old, recent)
	}))
	defer srv.Close()

	c := New()
	c.NPMBase = srv.URL
	c.HTTP = srv.Client()

	findings, err := c.CheckNode(deptree.Node{Ecosystem: deptree.EcosystemNPM, Name: "dormant-npm", Version: "2.0.0"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	var foundDormant, foundChurn bool
	for _, f := range findings {
		if f.Rule == "dormant-release" && f.Severity == "MEDIUM" {
			foundDormant = true
		}
		if f.Rule == "maintainer-churn" && f.Severity == "MEDIUM" {
			foundChurn = true
		}
	}
	if !foundDormant {
		t.Errorf("expected dormant-release finding, got %+v", findings)
	}
	if !foundChurn {
		t.Errorf("expected maintainer-churn finding, got %+v", findings)
	}
}

func TestApplyDriftStack(t *testing.T) {
	findings := []Finding{
		{Package: "x", Rule: "dormant-release", Severity: "MEDIUM"},
		{Package: "x", Rule: "maintainer-churn", Severity: "MEDIUM"},
	}
	stacked := ApplyDriftStack(findings, true)
	for _, f := range stacked {
		if f.Severity != "HIGH" {
			t.Errorf("expected HIGH after drift stack, got %s", f.Severity)
		}
	}
	unchanged := ApplyDriftStack(findings, false)
	for _, f := range unchanged {
		if f.Severity != "MEDIUM" {
			t.Errorf("expected MEDIUM without drift, got %s", f.Severity)
		}
	}
}

func TestCheckNodeUnsupported(t *testing.T) {
	c := New()
	findings, err := c.CheckNode(deptree.Node{Ecosystem: deptree.EcosystemGoMod, Name: "foo", Version: "v1.0.0"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(findings) != 0 {
		t.Fatalf("expected no findings for unsupported ecosystem, got %+v", findings)
	}
}

func TestCheckNodePyPIActivePackage(t *testing.T) {
	now := time.Now().UTC()
	r1 := now.AddDate(0, 0, -5).Format(time.RFC3339)
	r2 := now.AddDate(0, 0, -3).Format(time.RFC3339)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/pypi/active-pkg/json" {
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		fmt.Fprintf(w, `{
			"info": {"author": "Alice", "maintainer": "Alice"},
			"releases": {
				"1.0.0": [{"upload_time": %q}],
				"2.0.0": [{"upload_time": %q}]
			}
		}`, r1, r2)
	}))
	defer srv.Close()

	c := New()
	c.PyPIBase = srv.URL
	c.HTTP = srv.Client()

	findings, err := c.CheckNode(deptree.Node{Ecosystem: deptree.EcosystemPyPI, Name: "active-pkg", Version: "2.0.0"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	// Should only have maintainer-churn, not dormant-release
	var foundDormant bool
	for _, f := range findings {
		if f.Rule == "dormant-release" {
			foundDormant = true
		}
	}
	if foundDormant {
		t.Errorf("active package should not trigger dormant-release, got %+v", findings)
	}
}
