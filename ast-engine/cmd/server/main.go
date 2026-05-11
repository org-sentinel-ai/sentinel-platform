// ast-engine HTTP server.  Exposes capability classification,
// safe-version lookup, and health endpoints over :8081 per PRD §2.3.
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"os"
	"time"

	"github.com/sentinel-ai/sentinel/ast-engine/internal/capabilities"
	"github.com/sentinel-ai/sentinel/ast-engine/internal/deptree"
	"github.com/sentinel-ai/sentinel/ast-engine/internal/registry"
	"github.com/sentinel-ai/sentinel/ast-engine/internal/typosquat"
)

func main() {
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
