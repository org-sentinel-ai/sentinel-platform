package server

import (
	"encoding/json"
	"net/http"

	"github.com/gorilla/mux"
	"github.com/sentinel-ai/sentinel/control-plane/internal/alerts"
	"github.com/sentinel-ai/sentinel/control-plane/internal/audit"
	"github.com/sentinel-ai/sentinel/control-plane/internal/auth"
	"github.com/sentinel-ai/sentinel/control-plane/internal/clickhouse"
	"github.com/sentinel-ai/sentinel/control-plane/internal/drift"
	forensicsclient "github.com/sentinel-ai/sentinel/control-plane/internal/forensics_client"
	"github.com/sentinel-ai/sentinel/control-plane/internal/graph"
	"github.com/sentinel-ai/sentinel/control-plane/internal/kpi"
	"github.com/sentinel-ai/sentinel/control-plane/internal/novelty"
	"github.com/sentinel-ai/sentinel/control-plane/internal/otlp"
	"github.com/sentinel-ai/sentinel/control-plane/internal/policies"
	"github.com/sentinel-ai/sentinel/control-plane/internal/services"
	"github.com/sentinel-ai/sentinel/control-plane/internal/simulator"
	"github.com/sentinel-ai/sentinel/control-plane/internal/slack"
	"github.com/sentinel-ai/sentinel/control-plane/internal/suppressions"
	"google.golang.org/grpc"
)

// RegisterAll wires all gRPC services onto the provided server.
func RegisterAll(
	grpcServer *grpc.Server,
	db interface{},
	alertStore *alerts.Store,
	policyStore *policies.Store,
	slackWebhook string,
) {
	_ = grpcServer
	_ = db
	_ = alertStore
	_ = policyStore
	_ = slackWebhook
}

type ServerDeps struct {
	AlertStore     *alerts.Store
	PolicyStore    *policies.Store
	PolicyWatcher  *policies.Watcher
	ServiceStore   *services.Store
	Novelty        *novelty.Detector
	Suppressions   *suppressions.Store
	Slack          *slack.Notifier
	Drift          *drift.Detector
	OTLPHandler    *otlp.Handler
	GraphStore     *graph.Store
	AuditStore     *audit.Store
	Forensics      *forensicsclient.Client
	SaaSURL        string
	ClickHouse     *clickhouse.Client
	Simulator      *simulator.Engine
	NextAuthSecret string
	KPIStore       *kpi.Store
}

// RegisterHTTPRoutes wires REST handlers for the dashboard.
func RegisterHTTPRoutes(r *mux.Router, deps *ServerDeps) {
	r.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]string{"status": "ok"})
	}).Methods("GET")

	// API sub-router with JWT session validation.
	api := r.PathPrefix("/api/v1").Subrouter()
	api.Use(auth.JWTAuthMiddleware(deps.NextAuthSecret))

	// Events ingestion (agent → control plane)
	api.HandleFunc("/events", ingestEventHandler(deps)).Methods("POST")

	// Alerts REST
	api.HandleFunc("/alerts", listAlertsHandler(deps.AlertStore)).Methods("GET")
	api.HandleFunc("/alerts", createAlertHandler(deps.AlertStore)).Methods("POST")
	api.HandleFunc("/alerts/{id}", getAlertHandler(deps.AlertStore)).Methods("GET")
	api.HandleFunc("/alerts/{id}/ack", ackAlertHandler(deps.AlertStore)).Methods("POST")
	api.HandleFunc("/alerts/{id}/resolve", resolveAlertHandler(deps.AlertStore)).Methods("POST")
	api.HandleFunc("/alerts/{id}/suppress", suppressAlertHandler(deps.AlertStore)).Methods("POST")

	// SSE stream for live alerts
	api.HandleFunc("/alerts/stream", streamAlertsHandler(deps.AlertStore)).Methods("GET")

	// Policies REST (Week 3 deliverables)
	api.HandleFunc("/policies", listPoliciesHandler(deps)).Methods("GET")
	api.HandleFunc("/policies", createPolicyHandler(deps)).Methods("POST")
	api.HandleFunc("/policies/{name}", getPolicyHandler(deps)).Methods("GET")
	api.HandleFunc("/policies/{name}", deletePolicyHandler(deps)).Methods("DELETE")

	// Suppressions REST (Week 7)
	api.HandleFunc("/suppressions", listSuppressionsHandler(deps)).Methods("GET")
	api.HandleFunc("/suppressions", createSuppressionHandler(deps)).Methods("POST")
	api.HandleFunc("/suppressions/{id}", deleteSuppressionHandler(deps)).Methods("DELETE")

	// Audit log (Week 5)
	api.HandleFunc("/audit", listAuditHandler(deps)).Methods("GET")

	// Service graph (Week 6)
	api.HandleFunc("/graph/services", graphServicesHandler(deps)).Methods("GET")
	api.HandleFunc("/graph/blast-radius", blastRadiusHandler(deps)).Methods("GET")

	// Services REST
	api.HandleFunc("/services", listServicesHandler(deps.ServiceStore)).Methods("GET")

	// OTLP ingest (Week 6) — outside /api/v1 prefix.
	if deps.OTLPHandler != nil {
		r.Handle("/v1/traces", deps.OTLPHandler).Methods("POST")
	}
	// Analytics (ClickHouse) REST
	if deps.ClickHouse != nil {
		api.HandleFunc("/analytics/time-series", timeSeriesHandler(deps.ClickHouse)).Methods("GET")
		api.HandleFunc("/analytics/top-packages", topPackagesHandler(deps.ClickHouse)).Methods("GET")
	}

	// What-If Simulator
	api.HandleFunc("/simulate", createSimulationHandler(deps)).Methods("POST")
	api.HandleFunc("/simulate/{id}", getSimulationHandler(deps)).Methods("GET")

	// KPIs (SEN-41)
	if deps.KPIStore != nil {
		api.HandleFunc("/kpis", kpi.Handler(deps.KPIStore)).Methods("GET")
	}
}

type apiError struct {
	Status  int    `json:"-"`
	Code    string `json:"code"`
	Message string `json:"message"`
}

func writeErr(w http.ResponseWriter, status int, code, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]interface{}{
		"error": apiError{Status: status, Code: code, Message: msg},
	})
}
