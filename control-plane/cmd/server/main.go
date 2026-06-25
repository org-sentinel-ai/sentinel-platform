package main

import (
	"context"
	"flag"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/gorilla/mux"
	"github.com/rs/cors"
	"github.com/sentinel-ai/sentinel/control-plane/internal/alerts"
	"github.com/sentinel-ai/sentinel/control-plane/internal/audit"
	"github.com/sentinel-ai/sentinel/control-plane/internal/clickhouse"
	"github.com/sentinel-ai/sentinel/control-plane/internal/controller"
	"github.com/sentinel-ai/sentinel/control-plane/internal/db"
	"github.com/sentinel-ai/sentinel/control-plane/internal/drift"
	forensicsclient "github.com/sentinel-ai/sentinel/control-plane/internal/forensics_client"
	"github.com/sentinel-ai/sentinel/control-plane/internal/graph"
	"github.com/sentinel-ai/sentinel/control-plane/internal/kpi"
	"github.com/sentinel-ai/sentinel/control-plane/internal/novelty"
	"github.com/sentinel-ai/sentinel/control-plane/internal/otlp"
	"github.com/sentinel-ai/sentinel/control-plane/internal/policies"
	"github.com/sentinel-ai/sentinel/control-plane/internal/server"
	"github.com/sentinel-ai/sentinel/control-plane/internal/services"
	"github.com/sentinel-ai/sentinel/control-plane/internal/slack"
	"github.com/sentinel-ai/sentinel/control-plane/internal/suppressions"
	"github.com/sirupsen/logrus"
	"google.golang.org/grpc"
)

func main() {
	var (
		skipMigrate    = flag.Bool("skip-migrate", false, "Skip database migrations on startup")
		migrationsPath = flag.String("migrations-path", getEnv("SENTINEL_MIGRATIONS_PATH", "control-plane/migrations"), "Path to migration files")
		grpcAddr       = flag.String("grpc-addr", getEnv("SENTINEL_GRPC_ADDR", "0.0.0.0:50051"), "gRPC listen address")
		httpAddr       = flag.String("http-addr", getEnv("SENTINEL_HTTP_ADDR", "0.0.0.0:8080"), "HTTP listen address")
		databaseURL    = flag.String("db-url", getEnv("SENTINEL_DATABASE_URL", "postgres://sentinel:sentinel@localhost:5432/sentinel?sslmode=disable"), "Postgres URL")
		logLevel       = flag.String("log-level", getEnv("SENTINEL_LOG_LEVEL", "info"), "Log level")
		slackWebhook   = flag.String("slack-webhook", getEnv("SENTINEL_SLACK_WEBHOOK_URL", ""), "Slack webhook URL for alerts")
		policiesDir    = flag.String("policies-dir", getEnv("SENTINEL_POLICIES_DIR", "/etc/sentinel/policies"), "Directory containing SentinelPolicy YAML files")
		astEngineURL   = flag.String("ast-engine-url", getEnv("AST_ENGINE_URL", "http://ast-engine:8081"), "AST engine base URL")
		forensicsURL   = flag.String("forensics-url", getEnv("FORENSICS_URL", "http://forensics:8082"), "Forensics service base URL")
		saasURL        = flag.String("saas-url", getEnv("SENTINEL_SAAS_URL", ""), "SaaS control plane URL")
		nextAuthSecret = flag.String("nextauth-secret", getEnv("NEXTAUTH_SECRET", ""), "NextAuth secret for JWT validation")
		healthcheck    = flag.Bool("healthcheck", false, "Run healthcheck and exit")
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
	log := logrus.WithField("component", "control-plane")

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Database
	pool, err := db.NewPool(ctx, *databaseURL)
	if err != nil {
		log.WithError(err).Fatal("failed to connect to database")
	}
	defer pool.Close()

	if !*skipMigrate {
		log.Info("running migrations")
		if err := db.Migrate(*databaseURL, *migrationsPath); err != nil {
			log.WithError(err).Fatal("migration failed")
		}
		log.Info("migrations complete")
	}

	// Internal stores & detectors.
	alertStore := alerts.NewStore(pool)
	policyStore := policies.NewStore(pool)
	serviceStore := services.NewStore(pool)
	noveltyDetector := novelty.NewDetector(pool)
	suppressionStore := suppressions.NewStore(pool)
	slackNotifier := slack.NewNotifier(*slackWebhook)
	driftDetector := drift.NewDetector(*astEngineURL, nil)
	auditStore := audit.NewStore(pool)
	graphStore := graph.NewStore(pool)

	// OTLP ingest with coalesced edge writer.
	edgeStore := otlp.NewEdgeStore(pool)
	otlpHandler := otlp.NewHandler(edgeStore)
	go func() {
		if err := edgeStore.Run(ctx); err != nil && err != context.Canceled {
			log.WithError(err).Warn("edge store exited")
		}
	}()

	// Forensics client (async).
	forensicsClient := forensicsclient.NewClient(*forensicsURL, pool, 0, 0)
	forensicsClient.Start(ctx)

	// Policy hot-reload watcher.
	policyWatcher := policies.NewWatcher(*policiesDir, policyStore)
	go func() {
		if err := policyWatcher.Run(ctx); err != nil && err != context.Canceled {
			log.WithError(err).Warn("policy watcher exited")
		}
	}()

	// CRD controller (optional).
	if os.Getenv("ENABLE_CRD_CONTROLLER") == "true" {
		crdController := controller.New(policyStore, policyWatcher, auditStore)
		go func() {
			if err := crdController.Run(ctx); err != nil && err != context.Canceled {
				log.WithError(err).Warn("CRD controller exited")
			}
		}()
	}

	// ClickHouse is optional — enabled via CLICKHOUSE_ADDR.
	var chClient *clickhouse.Client
	if chAddr := getEnv("CLICKHOUSE_ADDR", ""); chAddr != "" {
		chUser := getEnv("CLICKHOUSE_USER", "")
		chPass := getEnv("CLICKHOUSE_PASSWORD", "")
		var err error
		chClient, err = clickhouse.NewClientWithAuth(chAddr, chUser, chPass)
		if err != nil {
			log.WithError(err).Warn("clickhouse unavailable, continuing without analytics")
		} else {
			if err := chClient.CreateEventsTable(); err != nil {
				log.WithError(err).Warn("clickhouse create table failed, continuing")
			}
		}
	}

	deps := &server.ServerDeps{
		AlertStore:     alertStore,
		PolicyStore:    policyStore,
		PolicyWatcher:  policyWatcher,
		ServiceStore:   serviceStore,
		Novelty:        noveltyDetector,
		Suppressions:   suppressionStore,
		Slack:          slackNotifier,
		Drift:          driftDetector,
		OTLPHandler:    otlpHandler,
		GraphStore:     graphStore,
		AuditStore:     auditStore,
		Forensics:      forensicsClient,
		NextAuthSecret: *nextAuthSecret,
		ClickHouse:     chClient,
		SaaSURL:        *saasURL,
		KPIStore:       kpi.NewStore(pool),
	}

	// gRPC server.
	grpcServer := grpc.NewServer()
	server.RegisterAll(grpcServer, pool, alertStore, policyStore, *slackWebhook)

	grpcLis, err := net.Listen("tcp", *grpcAddr)
	if err != nil {
		log.WithError(err).Fatal("failed to listen gRPC")
	}
	go func() {
		log.WithField("addr", *grpcAddr).Info("gRPC server starting")
		if err := grpcServer.Serve(grpcLis); err != nil {
			log.WithError(err).Error("gRPC server exited")
		}
	}()

	// HTTP / REST server.
	router := mux.NewRouter()
	server.RegisterHTTPRoutes(router, deps)

	handler := cors.New(cors.Options{
		AllowedOrigins: []string{"*"},
		AllowedMethods: []string{"GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"},
		AllowedHeaders: []string{"*"},
	}).Handler(router)

	httpServer := &http.Server{
		Addr:         *httpAddr,
		Handler:      handler,
		ReadTimeout:  30 * time.Second,
		WriteTimeout: 60 * time.Second,
	}
	go func() {
		log.WithField("addr", *httpAddr).Info("HTTP server starting")
		if err := httpServer.ListenAndServe(); err != nil && err != http.ErrServerClosed {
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
	grpcServer.GracefulStop()
	_ = httpServer.Shutdown(shutdownCtx)
	cancel()
	forensicsClient.Stop()
	log.Info("shutdown complete")
}

func getEnv(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}
