package registry

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/sentinel-ai/sentinel/ast-engine/internal/deptree"
)

func TestPreviousVersionPyPI(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, `{"releases":{
			"1.0.0":[{"upload_time_iso_8601":"2020-01-01T00:00:00Z"}],
			"1.1.0":[{"upload_time_iso_8601":"2021-01-01T00:00:00Z"}],
			"1.2.0":[{"upload_time_iso_8601":"2022-01-01T00:00:00Z"}]
		}}`)
	}))
	defer srv.Close()

	f := &Fetcher{HTTP: srv.Client(), IndexBasePyPI: srv.URL}
	prev, err := f.PreviousVersion(context.Background(),
		deptree.Node{Ecosystem: deptree.EcosystemPyPI, Name: "demo", Version: "1.2.0"})
	if err != nil {
		t.Fatal(err)
	}
	if prev != "1.1.0" {
		t.Fatalf("want 1.1.0, got %q", prev)
	}
}

func TestPreviousVersionPyPIFirstRelease(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, `{"releases":{
			"1.0.0":[{"upload_time_iso_8601":"2020-01-01T00:00:00Z"}],
			"1.1.0":[{"upload_time_iso_8601":"2021-01-01T00:00:00Z"}]
		}}`)
	}))
	defer srv.Close()

	f := &Fetcher{HTTP: srv.Client(), IndexBasePyPI: srv.URL}
	prev, err := f.PreviousVersion(context.Background(),
		deptree.Node{Ecosystem: deptree.EcosystemPyPI, Name: "demo", Version: "1.0.0"})
	if err != nil {
		t.Fatal(err)
	}
	if prev != "" {
		t.Fatalf("first release should have no predecessor, got %q", prev)
	}
}

func TestPreviousVersionNPM(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, `{"time":{
			"created":"2019-01-01T00:00:00Z",
			"1.0.0":"2020-01-01T00:00:00Z",
			"1.5.0":"2021-03-01T00:00:00Z",
			"2.0.0":"2021-06-01T00:00:00Z",
			"modified":"2022-01-01T00:00:00Z"
		}}`)
	}))
	defer srv.Close()

	f := &Fetcher{HTTP: srv.Client(), IndexBaseNPM: srv.URL}
	prev, err := f.PreviousVersion(context.Background(),
		deptree.Node{Ecosystem: deptree.EcosystemNPM, Name: "demo", Version: "2.0.0"})
	if err != nil {
		t.Fatal(err)
	}
	if prev != "1.5.0" {
		t.Fatalf("want 1.5.0 (latest before 2.0.0), got %q", prev)
	}
}

func TestPreviousVersionUnknownVersion(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, `{"releases":{"1.0.0":[{"upload_time_iso_8601":"2020-01-01T00:00:00Z"}]}}`)
	}))
	defer srv.Close()

	f := &Fetcher{HTTP: srv.Client(), IndexBasePyPI: srv.URL}
	_, err := f.PreviousVersion(context.Background(),
		deptree.Node{Ecosystem: deptree.EcosystemPyPI, Name: "demo", Version: "9.9.9"})
	if err == nil {
		t.Fatal("expected error for version not in index")
	}
}
