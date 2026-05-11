package drift

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestBumpSeverity(t *testing.T) {
	cases := map[string]string{
		"INFO":     "LOW",
		"LOW":      "MEDIUM",
		"MEDIUM":   "HIGH",
		"HIGH":     "CRITICAL",
		"CRITICAL": "CRITICAL",
		"weird":    "weird",
	}
	for in, want := range cases {
		if got := BumpSeverity(in); got != want {
			t.Errorf("BumpSeverity(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestDeriveRuntimeCapability(t *testing.T) {
	cases := []struct {
		facts EventFacts
		want  string
	}{
		{EventFacts{SyscallName: "tcp_connect"}, "NETWORK_EGRESS"},
		{EventFacts{HasNetworkDst: true}, "NETWORK_EGRESS"},
		{EventFacts{SyscallName: "execve"}, "PROCESS_SPAWN"},
		{EventFacts{FileOperation: "write"}, "FILE_WRITE"},
		{EventFacts{FileOperation: "read"}, "FILE_READ"},
		{EventFacts{}, ""},
	}
	for _, c := range cases {
		if got := DeriveRuntimeCapability(c.facts); got != c.want {
			t.Errorf("DeriveRuntimeCapability(%+v) = %q, want %q", c.facts, got, c.want)
		}
	}
}

func TestEvaluate_DriftAndCache(t *testing.T) {
	calls := 0
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if r.URL.Query().Get("package") == "missing-pkg" {
			http.NotFound(w, r)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"capabilities": []string{"FILE_READ"},
		})
	}))
	defer ts.Close()

	d := NewDetector(ts.URL, ts.Client())

	// Drift case: runtime is NETWORK_EGRESS, declared only has FILE_READ.
	res, err := d.Evaluate(context.Background(), EventFacts{
		Ecosystem: "python", Package: "requests", Version: "2.31.0",
		SyscallName: "tcp_connect",
	})
	if err != nil {
		t.Fatalf("Evaluate: %v", err)
	}
	if !res.Drift {
		t.Fatal("expected drift=true")
	}

	// Cache hit: a second call should not hit the server.
	startCalls := calls
	_, err = d.Evaluate(context.Background(), EventFacts{
		Ecosystem: "python", Package: "requests", Version: "2.31.0",
		FileOperation: "read",
	})
	if err != nil {
		t.Fatalf("Evaluate cache: %v", err)
	}
	if calls != startCalls {
		t.Fatalf("expected cached call, got %d new requests", calls-startCalls)
	}

	// 404 path: AST says unknown — no drift, cached as missing.
	res, err = d.Evaluate(context.Background(), EventFacts{
		Ecosystem: "python", Package: "missing-pkg", Version: "1.0.0",
		SyscallName: "tcp_connect",
	})
	if err != nil {
		t.Fatalf("Evaluate missing: %v", err)
	}
	if res.Drift {
		t.Fatal("expected no drift when AST returns 404")
	}

	// No runtime capability → no drift, no AST call.
	startCalls = calls
	res, err = d.Evaluate(context.Background(), EventFacts{
		Ecosystem: "python", Package: "requests", Version: "2.31.0",
	})
	if err != nil {
		t.Fatalf("Evaluate no-cap: %v", err)
	}
	if res.Drift {
		t.Fatal("no runtime cap should yield no drift")
	}
	if calls != startCalls {
		t.Fatal("should not call AST when runtime cap is empty")
	}

	// Package empty → no AST call.
	res, err = d.Evaluate(context.Background(), EventFacts{SyscallName: "tcp_connect"})
	if err != nil || res.Drift {
		t.Fatalf("empty package: unexpected drift/err: %v %v", res, err)
	}
}

func TestEvaluate_ASTUnreachable(t *testing.T) {
	d := NewDetector("http://127.0.0.1:1", &http.Client{Timeout: 100 * time.Millisecond})
	res, err := d.Evaluate(context.Background(), EventFacts{
		Ecosystem: "python", Package: "x", Version: "1",
		SyscallName: "tcp_connect",
	})
	if err != nil {
		t.Fatalf("expected soft failure, got err: %v", err)
	}
	if res.Drift {
		t.Fatal("AST unreachable must not produce drift=true")
	}
}
