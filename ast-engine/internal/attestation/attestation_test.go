package attestation

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestCheckNeverAttested(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	c := New()
	c.Base = srv.URL
	c.HTTP = srv.Client()

	findings, err := c.Check("deadbeef", "", "")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(findings) != 0 {
		t.Fatalf("never-attested should return no findings, got %+v", findings)
	}
}

func TestCheckPreviouslyAttestedNowMissing(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	c := New()
	c.Base = srv.URL
	c.HTTP = srv.Client()

	findings, err := c.Check("deadbeef", "", "old-uuid")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(findings) != 1 || findings[0].Severity != "MEDIUM" {
		t.Fatalf("expected MEDIUM missing-attestation finding, got %+v", findings)
	}
}

func TestCheckSignerMismatch(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, `{
			"entry-uuid": {
				"verification": {
					"signatures": [
						{"subject": "unexpected@example.com"}
					]
				}
			}
		}`)
	}))
	defer srv.Close()

	c := New()
	c.Base = srv.URL
	c.HTTP = srv.Client()

	findings, err := c.Check("deadbeef", "expected@example.com", "")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(findings) != 1 || findings[0].Severity != "HIGH" {
		t.Fatalf("expected HIGH signer-mismatch finding, got %+v", findings)
	}
	if findings[0].Rule != "signer-mismatch" {
		t.Fatalf("expected signer-mismatch rule, got %s", findings[0].Rule)
	}
}

func TestCheckSignerMatch(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, `{
			"entry-uuid": {
				"verification": {
					"signatures": [
						{"subject": "expected@example.com"}
					]
				}
			}
		}`)
	}))
	defer srv.Close()

	c := New()
	c.Base = srv.URL
	c.HTTP = srv.Client()

	findings, err := c.Check("deadbeef", "expected@example.com", "")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(findings) != 0 {
		t.Fatalf("expected no findings when signer matches, got %+v", findings)
	}
}

func TestStripPrefix(t *testing.T) {
	if got := stripPrefix("sha256:abcd"); got != "abcd" {
		t.Errorf("stripPrefix sha256:abcd = %q, want abcd", got)
	}
	if got := stripPrefix("abcd"); got != "abcd" {
		t.Errorf("stripPrefix abcd = %q, want abcd", got)
	}
}
