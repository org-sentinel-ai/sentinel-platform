package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/gorilla/mux"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/rs/cors"
	"github.com/sentinel-ai/sentinel/saas-control-plane/internal/anonymizer"
	"github.com/sentinel-ai/sentinel/saas-control-plane/internal/billing"
	"github.com/sentinel-ai/sentinel/saas-control-plane/internal/tenant"
	"github.com/sirupsen/logrus"
)

func main() {
	var (
		httpAddr     = flag.String("http-addr", getEnv("SENTINEL_HTTP_ADDR", "0.0.0.0:8083"), "HTTP listen address")
		databaseURL  = flag.String("db-url", getEnv("SENTINEL_DATABASE_URL", "postgres://sentinel:sentinel@localhost:5432/sentinel?sslmode=disable"), "Postgres URL")
		logLevel     = flag.String("log-level", getEnv("SENTINEL_LOG_LEVEL", "info"), "Log level")
		llmURL       = flag.String("llm-url", getEnv("SENTINEL_LLM_URL", ""), "Tier-2 LLM URL")
		jwtSecretStr = flag.String("jwt-secret", getEnv("SENTINEL_JWT_SECRET", ""), "JWT secret for tenant tokens")
		healthcheck  = flag.Bool("healthcheck", false, "Run healthcheck and exit")
	)
	flag.Parse()

	if *healthcheck {
		_, port, _ := net.SplitHostPort(*httpAddr)
		resp, err := http.Get("http://localhost:" + port + "/health")
		if err != nil || resp.StatusCode != http.StatusOK {
			os.Exit(1)
		}
		resp.Body.Close()
		os.Exit(0)
	}

	lvl, err := logrus.ParseLevel(*logLevel)
	if err != nil {
		lvl = logrus.InfoLevel
	}
	logrus.SetLevel(lvl)
	logrus.SetFormatter(&logrus.JSONFormatter{})
	log := logrus.WithField("component", "saas-control-plane")

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Postgres pool.
	pool, err := pgxpool.New(ctx, *databaseURL)
	if err != nil {
		log.WithError(err).Fatal("failed to connect to postgres")
	}
	defer pool.Close()

	// Stores & services.
	tenantStore := tenant.NewStore(pool)
	stripeClient := billing.NewStripeClient()
	proxy := anonymizer.NewProxy(*llmURL, nil)

	// Router.
	router := mux.NewRouter()

	// Health.
	router.HandleFunc("/health", healthHandler(pool)).Methods("GET")

	// Billing routes (public webhook + authenticated API).
	billing.RegisterRoutes(router.PathPrefix("/v1/billing").Subrouter(), stripeClient)
	billing.RegisterRoutes(router.PathPrefix("/api/v1/billing").Subrouter(), stripeClient)

	// Tenant middleware on API routes.
	api := router.PathPrefix("/api/v1").Subrouter()
	api.Use(tenant.Middleware(tenant.Config{
		HeaderName: "X-Sentinel-Tenant-ID",
		JWTSecret:  []byte(*jwtSecretStr),
	}))

	// Telemetry proxy endpoint (receives from in-cluster control plane).
	api.HandleFunc("/telemetry", proxy.HandleHTTP).Methods("POST")

	// Tenant CRUD.
	api.HandleFunc("/tenants", createTenantHandler(tenantStore)).Methods("POST")
	api.HandleFunc("/tenants", listTenantsHandler(tenantStore)).Methods("GET")
	api.HandleFunc("/tenants/{tenant_id}", getTenantHandler(tenantStore)).Methods("GET")
	api.HandleFunc("/tenants/{tenant_id}", updateTenantHandler(tenantStore)).Methods("PUT")
	api.HandleFunc("/tenants/{tenant_id}", deleteTenantHandler(tenantStore)).Methods("DELETE")

	// CORS.
	handler := cors.New(cors.Options{
		AllowedOrigins:   []string{"*"},
		AllowedMethods:   []string{"GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"},
		AllowedHeaders:   []string{"*"},
		AllowCredentials: true,
	}).Handler(router)

	srv := &http.Server{
		Addr:         *httpAddr,
		Handler:      handler,
		ReadTimeout:  30 * time.Second,
		WriteTimeout: 60 * time.Second,
	}

	go func() {
		log.WithField("addr", *httpAddr).Info("SaaS control plane starting")
		if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.WithError(err).Error("HTTP server exited")
		}
	}()

	// Shutdown.
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	<-sigCh
	log.Info("shutting down")

	shutdownCtx, sCancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer sCancel()
	_ = srv.Shutdown(shutdownCtx)
	cancel()
	log.Info("shutdown complete")
}

// ---------------------------------------------------------------------------
// Health
// ---------------------------------------------------------------------------

func healthHandler(pool *pgxpool.Pool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
		defer cancel()
		var one int
		err := pool.QueryRow(ctx, "SELECT 1").Scan(&one)
		status := "ok"
		code := http.StatusOK
		if err != nil {
			status = "degraded"
			code = http.StatusServiceUnavailable
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(code)
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"status":   status,
			"database": err == nil,
		})
	}
}

// ---------------------------------------------------------------------------
// Tenant handlers
// ---------------------------------------------------------------------------

func createTenantHandler(store *tenant.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var t tenant.Tenant
		if err := json.NewDecoder(r.Body).Decode(&t); err != nil {
			http.Error(w, `{"error":"bad_request"}`, http.StatusBadRequest)
			return
		}
		if err := store.Create(r.Context(), &t); err != nil {
			logrus.WithError(err).Warn("create tenant failed")
			http.Error(w, `{"error":"create_failed"}`, http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(t)
	}
}

func listTenantsHandler(store *tenant.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		items, err := store.List(r.Context())
		if err != nil {
			http.Error(w, `{"error":"list_failed"}`, http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]interface{}{"tenants": items})
	}
}

func getTenantHandler(store *tenant.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id := mux.Vars(r)["tenant_id"]
		t, err := store.GetByTenantID(r.Context(), id)
		if err != nil {
			http.Error(w, `{"error":"not_found"}`, http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(t)
	}
}

func updateTenantHandler(store *tenant.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id := mux.Vars(r)["tenant_id"]
		var t tenant.Tenant
		if err := json.NewDecoder(r.Body).Decode(&t); err != nil {
			http.Error(w, `{"error":"bad_request"}`, http.StatusBadRequest)
			return
		}
		t.TenantID = id
		if err := store.Update(r.Context(), &t); err != nil {
			http.Error(w, `{"error":"update_failed"}`, http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(t)
	}
}

func deleteTenantHandler(store *tenant.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id := mux.Vars(r)["tenant_id"]
		if err := store.Delete(r.Context(), id); err != nil {
			http.Error(w, `{"error":"delete_failed"}`, http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

func getEnv(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

var _ = fmt.Sprintf // ensure fmt is used
