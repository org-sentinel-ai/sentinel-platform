// ast-engine HTTP server.  Exposes capability classification,
// safe-version lookup, and health endpoints over :8081 per PRD §2.3.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"time"

	"github.com/sentinel-ai/sentinel/ast-engine/internal/attestation"
	"github.com/sentinel-ai/sentinel/ast-engine/internal/capabilities"
	"github.com/sentinel-ai/sentinel/ast-engine/internal/deptree"
	"github.com/sentinel-ai/sentinel/ast-engine/internal/maintainer"
	"github.com/sentinel-ai/sentinel/ast-engine/internal/parsers"
	"github.com/sentinel-ai/sentinel/ast-engine/internal/registry"
	"github.com/sentinel-ai/sentinel/ast-engine/internal/sir"
	"github.com/sentinel-ai/sentinel/ast-engine/internal/typosquat"
)

func main() {
	healthcheck := flag.Bool("healthcheck", false, "Run healthcheck and exit")
	flag.Parse()

	if *healthcheck {
		addr := os.Getenv("AST_LISTEN_ADDR")
		if addr == "" {
			addr = ":8081"
		}
		_, port, _ := net.SplitHostPort(addr)
		resp, err := http.Get("http://localhost:" + port + "/healthz")
		if err != nil || resp.StatusCode != http.StatusOK {
			os.Exit(1)
		}
		resp.Body.Close()
		os.Exit(0)
	}

	cacheDir := os.Getenv("AST_CACHE_DIR")
	if cacheDir == "" {
		cacheDir = "/var/cache/sentinel/ast"
	}
	addr := os.Getenv("AST_LISTEN_ADDR")
	if addr == "" {
		addr = ":8081"
	}

	fetcher, err := registry.NewFetcher(cacheDir)
	if err != nil {
		log.Fatalf("init fetcher: %v", err)
	}
	classifier := capabilities.NewClassifier()

	mux := http.NewServeMux()

	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	})

	mux.HandleFunc("/v1/capabilities", func(w http.ResponseWriter, r *http.Request) {
		eco := r.URL.Query().Get("ecosystem")
		// Accept both `name` (documented public API, EXAMPLES.md) and
		// `package` (sent by the control-plane drift client,
		// control-plane/internal/drift/detector.go). Historically the
		// handler only read `name`, so drift's capability lookup silently
		// returned empty for every ecosystem — the param name was the
		// single biggest gate on the end-to-end capability-drift wedge.
		name := r.URL.Query().Get("name")
		if name == "" {
			name = r.URL.Query().Get("package")
		}
		version := r.URL.Query().Get("version")
		if eco == "" || name == "" || version == "" {
			http.Error(w, "ecosystem, name, version required", http.StatusBadRequest)
			return
		}
		node := deptree.Node{
			Ecosystem: deptree.Ecosystem(eco),
			Name:      name,
			Version:   version,
		}
		ctx, cancel := context.WithTimeout(r.Context(), 60*time.Second)
		defer cancel()
		dir, err := fetcher.Fetch(ctx, node)
		if err != nil {
			writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
			return
		}
		caps, err := classifier.Scan(node, dir)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"capabilities": caps.Sorted(),
			"scanned_at":   time.Now().UTC().Format(time.RFC3339),
			"source":       fmt.Sprintf("%s:%s:%s", eco, name, version),
			"cache_dir":    dir,
		})
	})

	mux.HandleFunc("/v1/safe-version", func(w http.ResponseWriter, r *http.Request) {
		eco := r.URL.Query().Get("ecosystem")
		name := r.URL.Query().Get("name")
		if eco == "" || name == "" {
			http.Error(w, "ecosystem, name required", http.StatusBadRequest)
			return
		}
		suggestions := typosquat.Suggest(eco, name, 3)
		writeJSON(w, http.StatusOK, map[string]any{
			"candidate":   name,
			"ecosystem":   eco,
			"suggestions": suggestions,
		})
	})

	// POST /v1/scan/typosquat — scan a parsed lockfile for typosquatting.
	mux.HandleFunc("/v1/scan/typosquat", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		var req struct {
			Ecosystem       string `json:"ecosystem"`
			LockfileName    string `json:"lockfile_name,omitempty"`
			LockfileContent []byte `json:"lockfile_content,omitempty"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "invalid JSON", http.StatusBadRequest)
			return
		}
		if req.Ecosystem == "" {
			http.Error(w, "ecosystem required", http.StatusBadRequest)
			return
		}
		var tree *deptree.DepTree
		var err error
		if req.LockfileName != "" && len(req.LockfileContent) > 0 {
			tree, err = parsers.ParseByFilename(req.LockfileName, req.LockfileContent)
		} else {
			http.Error(w, "lockfile_name and lockfile_content required", http.StatusBadRequest)
			return
		}
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		findings := typosquat.ScanLockfile(tree)
		writeJSON(w, http.StatusOK, map[string]any{
			"findings":   findings,
			"scanned_at": time.Now().UTC().Format(time.RFC3339),
		})
	})

	// POST /v1/scan/anomaly — scan a parsed lockfile for maintainer / freshness
	// anomalies (dormant release, maintainer churn).
	mux.HandleFunc("/v1/scan/anomaly", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		var req struct {
			Ecosystem       string `json:"ecosystem"`
			LockfileName    string `json:"lockfile_name,omitempty"`
			LockfileContent []byte `json:"lockfile_content,omitempty"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "invalid JSON", http.StatusBadRequest)
			return
		}
		if req.Ecosystem == "" {
			http.Error(w, "ecosystem required", http.StatusBadRequest)
			return
		}
		var tree *deptree.DepTree
		var err error
		if req.LockfileName != "" && len(req.LockfileContent) > 0 {
			tree, err = parsers.ParseByFilename(req.LockfileName, req.LockfileContent)
		} else {
			http.Error(w, "lockfile_name and lockfile_content required", http.StatusBadRequest)
			return
		}
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		mc := maintainer.New()
		var findings []maintainer.Finding
		for _, node := range tree.Nodes {
			f, err := mc.CheckNode(node)
			if err != nil {
				writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
				return
			}
			findings = append(findings, f...)
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"findings":   findings,
			"scanned_at": time.Now().UTC().Format(time.RFC3339),
		})
	})

	// POST /v1/scan/sigstore — verify Sigstore attestation for an artifact.
	mux.HandleFunc("/v1/scan/sigstore", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		var req struct {
			ArtifactHash    string `json:"artifact_hash"`
			ExpectedSigner  string `json:"expected_signer,omitempty"`
			PreviousEntryID string `json:"previous_entry_id,omitempty"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "invalid JSON", http.StatusBadRequest)
			return
		}
		if req.ArtifactHash == "" {
			http.Error(w, "artifact_hash required", http.StatusBadRequest)
			return
		}
		ac := attestation.New()
		findings, err := ac.Check(req.ArtifactHash, req.ExpectedSigner, req.PreviousEntryID)
		if err != nil {
			writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"findings":   findings,
			"scanned_at": time.Now().UTC().Format(time.RFC3339),
		})
	})

	// POST /v1/scan/divergence — compare a published artifact to its upstream
	// git tag (the xz-utils shape). Resolves the repo from registry metadata,
	// fetches both trees, and returns the structural-divergence report.
	mux.HandleFunc("/v1/scan/divergence", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		var req struct {
			Ecosystem string `json:"ecosystem"`
			Name      string `json:"name"`
			Version   string `json:"version"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "invalid JSON", http.StatusBadRequest)
			return
		}
		if req.Ecosystem == "" || req.Name == "" || req.Version == "" {
			http.Error(w, "ecosystem, name, version required", http.StatusBadRequest)
			return
		}
		node := deptree.Node{Ecosystem: deptree.Ecosystem(req.Ecosystem), Name: req.Name, Version: req.Version}
		repoURL, err := fetcher.RepoURL(r.Context(), node)
		if err != nil {
			writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
			return
		}
		if repoURL == "" {
			writeJSON(w, http.StatusOK, map[string]any{"resolved": false, "reason": "no upstream repo in registry metadata"})
			return
		}
		gitDir, err := fetcher.FetchGitTag(r.Context(), node, repoURL)
		if err != nil {
			writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
			return
		}
		if gitDir == "" {
			writeJSON(w, http.StatusOK, map[string]any{"resolved": false, "reason": "no matching git tag", "repo_url": repoURL})
			return
		}
		pubDir, err := fetcher.Fetch(r.Context(), node)
		if err != nil {
			writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
			return
		}
		rep, err := sir.SourceDivergence(pubDir, gitDir, false)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"resolved":         true,
			"repo_url":         repoURL,
			"matches":          rep.Matches,
			"suspicious_files": rep.SuspiciousFiles,
			"suspicious_score": rep.SuspiciousScore,
			"scanned_at":       time.Now().UTC().Format(time.RFC3339),
		})
	})

	// POST /v1/lockfile/parse — parse a raw lockfile into a normalised DepTree.
	// Routing precedence: explicit ?ecosystem= query param (gomod, maven, cargo,
	// pypi, npm), else fall back to filename-based dispatch.
	mux.HandleFunc("/v1/lockfile/parse", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		eco := r.URL.Query().Get("ecosystem")
		filename := r.URL.Query().Get("filename")
		body, err := io.ReadAll(io.LimitReader(r.Body, 16*1024*1024))
		if err != nil {
			http.Error(w, "read body: "+err.Error(), http.StatusBadRequest)
			return
		}
		var tree *deptree.DepTree
		if eco != "" {
			tree, err = parsers.ParseByEcosystem(eco, filename, body)
		} else if filename != "" {
			tree, err = parsers.ParseByFilename(filename, body)
		} else {
			http.Error(w, "ecosystem or filename query param required", http.StatusBadRequest)
			return
		}
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, tree)
	})

	// POST /v1/sir/build — construct a Sentinel-IR graph from lockfile + source tree.
	mux.HandleFunc("/v1/sir/build", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		var req struct {
			Ecosystem       string `json:"ecosystem"`
			Name            string `json:"name"`
			Version         string `json:"version"`
			SourceDir       string `json:"source_dir,omitempty"`
			LockfileName    string `json:"lockfile_name,omitempty"`
			LockfileContent []byte `json:"lockfile_content,omitempty"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "invalid JSON", http.StatusBadRequest)
			return
		}
		if req.Ecosystem == "" || req.Name == "" || req.Version == "" {
			http.Error(w, "ecosystem, name, version required", http.StatusBadRequest)
			return
		}
		node := deptree.Node{
			Ecosystem: deptree.Ecosystem(req.Ecosystem),
			Name:      req.Name,
			Version:   req.Version,
		}
		dir := req.SourceDir
		if dir == "" {
			ctx, cancel := context.WithTimeout(r.Context(), 60*time.Second)
			defer cancel()
			var err error
			dir, err = fetcher.Fetch(ctx, node)
			if err != nil {
				writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
				return
			}
		}
		var tree *deptree.DepTree
		if req.LockfileName != "" && len(req.LockfileContent) > 0 {
			var err error
			tree, err = parsers.ParseByFilename(req.LockfileName, req.LockfileContent)
			if err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
				return
			}
		}
		builder := sir.NewBuilder()
		graph, err := builder.Build(node, dir, tree)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, graph)
	})

	// GET /v1/sir/capabilities — backwards-compatible capability extraction via SIR.
	mux.HandleFunc("/v1/sir/capabilities", func(w http.ResponseWriter, r *http.Request) {
		eco := r.URL.Query().Get("ecosystem")
		name := r.URL.Query().Get("name")
		version := r.URL.Query().Get("version")
		if eco == "" || name == "" || version == "" {
			http.Error(w, "ecosystem, name, version required", http.StatusBadRequest)
			return
		}
		node := deptree.Node{
			Ecosystem: deptree.Ecosystem(eco),
			Name:      name,
			Version:   version,
		}
		ctx, cancel := context.WithTimeout(r.Context(), 60*time.Second)
		defer cancel()
		dir, err := fetcher.Fetch(ctx, node)
		if err != nil {
			writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
			return
		}
		builder := sir.NewBuilder()
		graph, err := builder.Build(node, dir, nil)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		idx := sir.NewIndex(graph)
		capIDs := idx.Capabilities(builder.PackageNodeID())
		capSet := make(capabilities.CapabilitySet)
		for _, id := range capIDs {
			for _, n := range graph.Nodes {
				if n.ID == id {
					if c, ok := n.Properties["capability"].(string); ok {
						capSet[capabilities.Capability(c)] = true
					}
					break
				}
			}
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"capabilities": capSet.Sorted(),
			"scanned_at":   time.Now().UTC().Format(time.RFC3339),
			"source":       fmt.Sprintf("%s:%s:%s", eco, name, version),
			"cache_dir":    dir,
		})
	})

	log.Printf("ast-engine listening on %s (cache=%s)", addr, cacheDir)
	srv := &http.Server{
		Addr:              addr,
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
	}
	if err := srv.ListenAndServe(); err != nil {
		log.Fatalf("listen: %v", err)
	}
}

func writeJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}
