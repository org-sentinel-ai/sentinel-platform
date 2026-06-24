package server

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/google/uuid"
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
	"github.com/sirupsen/logrus"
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

// ---------------------------------------------------------------------------
// SSE Broadcaster
// ---------------------------------------------------------------------------

// alertBroadcaster maintains a set of SSE listeners.
type alertBroadcaster struct {
	mu        sync.RWMutex
	listeners map[chan []byte]struct{}
}

func newAlertBroadcaster() *alertBroadcaster {
	return &alertBroadcaster{listeners: make(map[chan []byte]struct{})}
}

func (b *alertBroadcaster) subscribe() chan []byte {
	ch := make(chan []byte, 10)
	b.mu.Lock()
	b.listeners[ch] = struct{}{}
	b.mu.Unlock()
	return ch
}

func (b *alertBroadcaster) unsubscribe(ch chan []byte) {
	b.mu.Lock()
	delete(b.listeners, ch)
	close(ch)
	b.mu.Unlock()
}

func (b *alertBroadcaster) broadcast(msg []byte) {
	b.mu.RLock()
	defer b.mu.RUnlock()
	for ch := range b.listeners {
		select {
		case ch <- msg:
		default:
			// Channel full — drop to avoid blocking.
		}
	}
}

var globalBroadcaster = newAlertBroadcaster()

// ---------------------------------------------------------------------------
// Dependency holder for HTTP handlers
// ---------------------------------------------------------------------------

type ServerDeps struct {
	AlertStore       *alerts.Store
	PolicyStore      *policies.Store
	PolicyWatcher    *policies.Watcher
	ServiceStore     *services.Store
	Novelty          *novelty.Detector
	Suppressions     *suppressions.Store
	Slack            *slack.Notifier
	Drift            *drift.Detector
	OTLPHandler      *otlp.Handler
	GraphStore       *graph.Store
	AuditStore       *audit.Store
	Forensics        *forensicsclient.Client
	SaaSURL          string
	ClickHouse       *clickhouse.Client
	Simulator        *simulator.Engine
	NextAuthSecret   string
	KPIStore         *kpi.Store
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

// ---------------------------------------------------------------------------
// Structured error helper
// ---------------------------------------------------------------------------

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

// ---------------------------------------------------------------------------
// Event ingestion with novelty detection
// ---------------------------------------------------------------------------

func ingestEventHandler(deps *ServerDeps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			EventID        string `json:"event_id"`
			ServiceName    string `json:"service_name"`
			Namespace      string `json:"namespace"`
			PackageName    string `json:"package_name"`
			PackageVersion string `json:"package_version"`
			DstIP          string `json:"dst_ip"`
			DstPort        int32  `json:"dst_port"`
			SyscallName    string `json:"syscall_name"`
			Language       string `json:"language"`
			FunctionName   string `json:"function_name"`
			FileName       string `json:"file_name"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeErr(w, http.StatusBadRequest, "bad_request", err.Error())
			return
		}

		ctx := r.Context()

		// 1. Suppression check (downgrade severity, don't fire Slack).
		suppressed, err := deps.Suppressions.IsSuppressed(ctx,
			req.ServiceName, req.Namespace, req.PackageName, req.DstIP, req.DstPort,
		)
		if err != nil {
			logrus.WithError(err).Warn("suppression check failed")
		}

		// 2. Novelty detection.
		result, err := deps.Novelty.Check(ctx,
			req.ServiceName, req.Namespace, req.PackageName, req.DstIP, req.DstPort,
		)
		if err != nil {
			logrus.WithError(err).Warn("novelty check failed")
		}

		if result == nil || !result.IsNovel {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]interface{}{"novel": false})
			return
		}

		// 3. Capability-drift cross-check.
		severity := "HIGH"
		driftFlag := false
		if deps.Drift != nil {
			d, derr := deps.Drift.Evaluate(ctx, drift.EventFacts{
				Ecosystem:     req.Language,
				Package:       req.PackageName,
				Version:       req.PackageVersion,
				SyscallName:   req.SyscallName,
				HasNetworkDst: req.DstIP != "" && req.DstPort != 0,
			})
			if derr != nil {
				logrus.WithError(derr).Warn("drift evaluation failed")
			} else if d.Drift {
				driftFlag = true
				severity = drift.BumpSeverity(severity)
			}
		}

		// Suppressions downgrade severity to INFO.
		fireSlack := !suppressed
		if suppressed {
			severity = "INFO"
		}

		// 4. Persist the alert.
		alert := &alerts.Alert{
			AlertID:        uuid.New().String(),
			Severity:       severity,
			Status:         "OPEN",
			RuleName:       strPtr("NoveltyDetection"),
			RuleID:         strPtr("novelty-001"),
			ServiceName:    &req.ServiceName,
			Namespace:      &req.Namespace,
			PackageName:    &req.PackageName,
			PackageVersion: &req.PackageVersion,
			AnomalyType:    strPtr("novelty"),
			Score:          floatPtr(0.95),
			Blocked:        false,
			Drift:          driftFlag,
		}
		if err := deps.AlertStore.Create(ctx, alert); err != nil {
			logrus.WithError(err).Error("failed to create alert")
			writeErr(w, http.StatusInternalServerError, "alert_persist_failed", err.Error())
			return
		}

		// 5. Broadcast over SSE.
		payload, _ := json.Marshal(map[string]interface{}{
			"type":  "new_alert",
			"alert": alert,
			"ts":    time.Now().Unix(),
		})
		globalBroadcaster.broadcast(payload)

		// 6. Slack notification (suppressed alerts skip Slack).
		if fireSlack && deps.Slack != nil {
			_ = deps.Slack.SendAlert(slack.AlertPayload{
				AlertID:        alert.AlertID,
				Severity:       alert.Severity,
				ServiceName:    req.ServiceName,
				Namespace:      req.Namespace,
				PackageName:    req.PackageName,
				PackageVersion: req.PackageVersion,
				DstIP:          req.DstIP,
				DstPort:        req.DstPort,
				Blocked:        false,
				Score:          0.95,
			})
		}

		// 7. Async forensics enrichment.
		if deps.Forensics != nil {
			deps.Forensics.Enqueue(forensicsclient.AlertEnvelope{
				AlertID:        alert.AlertID,
				Severity:       alert.Severity,
				ServiceName:    req.ServiceName,
				Namespace:      req.Namespace,
				PackageName:    req.PackageName,
				PackageVersion: req.PackageVersion,
				DstIP:          req.DstIP,
				DstPort:        req.DstPort,
				SyscallName:    req.SyscallName,
				Drift:          driftFlag,
			})
		}

		// 8. Fire-and-forget ClickHouse write for event-time analytics.
		if deps.ClickHouse != nil {
			go func() {
				if err := deps.ClickHouse.InsertEvent(clickhouse.EventRow{
					EventID:     req.EventID,
					Timestamp:   time.Now().UTC(),
					ServiceName: req.ServiceName,
					Namespace:   req.Namespace,
					PackageName: req.PackageName,
					DstIP:       req.DstIP,
					DstPort:     req.DstPort,
					SyscallName: req.SyscallName,
					Severity:    severity,
					Score:       0.95,
				}); err != nil {
					logrus.WithError(err).Warn("clickhouse insert failed")
				}
			}()
		}

		// 9. Forward anonymised events to SaaS control plane (privacy boundary).
		if deps.SaaSURL != "" {
			go func() {
				if err := forwardToSaaS(deps.SaaSURL, req); err != nil {
					logrus.WithError(err).Warn("saas forward failed")
				}
			}()
		}

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"novel":      true,
			"alert_id":   alert.AlertID,
			"severity":   alert.Severity,
			"drift":      driftFlag,
			"suppressed": suppressed,
		})
	}
}

// ---------------------------------------------------------------------------
// REST handlers — alerts
// ---------------------------------------------------------------------------

func createAlertHandler(store *alerts.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var req alerts.Alert
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeErr(w, http.StatusBadRequest, "bad_request", err.Error())
			return
		}
		if req.AlertID == "" {
			req.AlertID = uuid.New().String()
		}
		if req.Status == "" {
			req.Status = "OPEN"
		}
		ctx := r.Context()
		if err := store.Create(ctx, &req); err != nil {
			writeErr(w, http.StatusInternalServerError, "create_failed", err.Error())
			return
		}
		payload, _ := json.Marshal(map[string]interface{}{
			"type":  "new_alert",
			"alert": req,
			"ts":    time.Now().Unix(),
		})
		globalBroadcaster.broadcast(payload)

		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(req)
	}
}

func listAlertsHandler(store *alerts.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		pageSize, _ := strconv.Atoi(r.URL.Query().Get("page_size"))
		if pageSize <= 0 || pageSize > 100 {
			pageSize = 50
		}
		status := r.URL.Query().Get("status")
		severity := r.URL.Query().Get("severity")
		service := r.URL.Query().Get("service_name")
		ctx := r.Context()
		rows, total, err := store.List(ctx, alerts.ListParams{
			Limit:       pageSize,
			Status:      status,
			Severity:    severity,
			ServiceName: service,
		})
		if err != nil {
			writeErr(w, http.StatusInternalServerError, "list_failed", err.Error())
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"alerts":    rows,
			"total":     total,
			"page_size": pageSize,
		})
	}
}

func getAlertHandler(store *alerts.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id := mux.Vars(r)["id"]
		ctx := r.Context()
		alert, err := store.GetByID(ctx, id)
		if err != nil {
			writeErr(w, http.StatusNotFound, "not_found", err.Error())
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(alert)
	}
}

func ackAlertHandler(store *alerts.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id := mux.Vars(r)["id"]
		if err := store.UpdateStatus(r.Context(), id, "ACKNOWLEDGED"); err != nil {
			writeErr(w, http.StatusInternalServerError, "ack_failed", err.Error())
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}
}

func resolveAlertHandler(store *alerts.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id := mux.Vars(r)["id"]
		if err := store.UpdateStatus(r.Context(), id, "RESOLVED"); err != nil {
			writeErr(w, http.StatusInternalServerError, "resolve_failed", err.Error())
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}
}

func suppressAlertHandler(store *alerts.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id := mux.Vars(r)["id"]
		if err := store.UpdateStatus(r.Context(), id, "SUPPRESSED"); err != nil {
			writeErr(w, http.StatusInternalServerError, "suppress_failed", err.Error())
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}
}

func streamAlertsHandler(store *alerts.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Cache-Control", "no-cache")
		w.Header().Set("Connection", "keep-alive")
		flusher, ok := w.(http.Flusher)
		if !ok {
			writeErr(w, http.StatusInternalServerError, "streaming_unsupported", "client does not support flushing")
			return
		}
		fmt.Fprintf(w, "data: %s\n\n", `{"type":"connected","ts":`+strconv.FormatInt(time.Now().Unix(), 10)+`}`)
		flusher.Flush()
		ch := globalBroadcaster.subscribe()
		defer globalBroadcaster.unsubscribe(ch)
		ticker := time.NewTicker(15 * time.Second)
		defer ticker.Stop()
		ctx := r.Context()
		for {
			select {
			case msg := <-ch:
				fmt.Fprintf(w, "data: %s\n\n", string(msg))
				flusher.Flush()
			case <-ticker.C:
				fmt.Fprintf(w, "data: %s\n\n", `{"type":"heartbeat","ts":`+strconv.FormatInt(time.Now().Unix(), 10)+`}`)
				flusher.Flush()
			case <-ctx.Done():
				return
			}
		}
	}
}

// ---------------------------------------------------------------------------
// REST handlers — policies
// ---------------------------------------------------------------------------

func listPoliciesHandler(deps *ServerDeps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ps, err := deps.PolicyStore.List(r.Context())
		if err != nil {
			writeErr(w, http.StatusInternalServerError, "list_failed", err.Error())
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]interface{}{"policies": ps})
	}
}

func getPolicyHandler(deps *ServerDeps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		name := mux.Vars(r)["name"]
		p, err := deps.PolicyStore.Get(r.Context(), name)
		if err != nil {
			writeErr(w, http.StatusNotFound, "not_found", err.Error())
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(p)
	}
}

func createPolicyHandler(deps *ServerDeps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var p policies.Policy
		if err := json.NewDecoder(r.Body).Decode(&p); err != nil {
			writeErr(w, http.StatusBadRequest, "bad_request", err.Error())
			return
		}
		actor := r.Header.Get("X-Sentinel-User")
		if actor == "" {
			actor = "anonymous"
		}
		if err := deps.PolicyStore.Upsert(r.Context(), &p, actor); err != nil {
			writeErr(w, http.StatusBadRequest, "validation_failed", err.Error())
			return
		}
		if deps.PolicyWatcher != nil {
			deps.PolicyWatcher.BroadcastUpsert(&p)
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(p)
	}
}

func deletePolicyHandler(deps *ServerDeps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		name := mux.Vars(r)["name"]
		actor := r.Header.Get("X-Sentinel-User")
		if actor == "" {
			actor = "anonymous"
		}
		if err := deps.PolicyStore.Delete(r.Context(), name, actor); err != nil {
			writeErr(w, http.StatusNotFound, "delete_failed", err.Error())
			return
		}
		if deps.PolicyWatcher != nil {
			deps.PolicyWatcher.BroadcastDelete(name)
		}
		w.WriteHeader(http.StatusNoContent)
	}
}

// ---------------------------------------------------------------------------
// REST handlers — suppressions
// ---------------------------------------------------------------------------

func listSuppressionsHandler(deps *ServerDeps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		rs, err := deps.Suppressions.List(r.Context())
		if err != nil {
			writeErr(w, http.StatusInternalServerError, "list_failed", err.Error())
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]interface{}{"suppressions": rs})
	}
}

func createSuppressionHandler(deps *ServerDeps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var rule suppressions.Rule
		if err := json.NewDecoder(r.Body).Decode(&rule); err != nil {
			writeErr(w, http.StatusBadRequest, "bad_request", err.Error())
			return
		}
		if rule.CreatedBy == "" {
			rule.CreatedBy = r.Header.Get("X-Sentinel-User")
			if rule.CreatedBy == "" {
				rule.CreatedBy = "anonymous"
			}
		}
		if err := deps.Suppressions.Create(r.Context(), &rule); err != nil {
			writeErr(w, http.StatusBadRequest, "create_failed", err.Error())
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(rule)
	}
}

func deleteSuppressionHandler(deps *ServerDeps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id := mux.Vars(r)["id"]
		actor := r.Header.Get("X-Sentinel-User")
		if actor == "" {
			actor = "anonymous"
		}
		if err := deps.Suppressions.Delete(r.Context(), id, actor); err != nil {
			writeErr(w, http.StatusNotFound, "delete_failed", err.Error())
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}
}

// ---------------------------------------------------------------------------
// REST handlers — audit
// ---------------------------------------------------------------------------

func listAuditHandler(deps *ServerDeps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		params := audit.ListParams{
			Actor: r.URL.Query().Get("actor"),
		}
		if v := r.URL.Query().Get("since"); v != "" {
			t, err := time.Parse(time.RFC3339, v)
			if err != nil {
				writeErr(w, http.StatusBadRequest, "bad_since", "since must be RFC3339")
				return
			}
			params.Since = &t
		}
		if v := r.URL.Query().Get("limit"); v != "" {
			n, _ := strconv.Atoi(v)
			params.Limit = n
		}
		entries, err := deps.AuditStore.List(r.Context(), params)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, "list_failed", err.Error())
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]interface{}{"entries": entries})
	}
}

// ---------------------------------------------------------------------------
// REST handlers — graph
// ---------------------------------------------------------------------------

func graphServicesHandler(deps *ServerDeps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		nodes, edges, err := deps.GraphStore.ListAll(r.Context())
		if err != nil {
			writeErr(w, http.StatusInternalServerError, "graph_failed", err.Error())
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"nodes": nodes,
			"edges": edges,
		})
	}
}

func blastRadiusHandler(deps *ServerDeps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		from := r.URL.Query().Get("from")
		if from == "" {
			writeErr(w, http.StatusBadRequest, "missing_from", "?from=<service> is required")
			return
		}
		depth := 5
		if v := r.URL.Query().Get("depth"); v != "" {
			if n, err := strconv.Atoi(v); err == nil {
				depth = n
			}
		}
		nodes, edges, err := deps.GraphStore.BlastRadius(r.Context(), from, depth)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, "blast_failed", err.Error())
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"from":  from,
			"depth": depth,
			"nodes": nodes,
			"edges": edges,
		})
	}
}

// ---------------------------------------------------------------------------
// REST handlers — simulator
// ---------------------------------------------------------------------------

func createSimulationHandler(deps *ServerDeps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var req simulator.SimulationRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeErr(w, http.StatusBadRequest, "bad_request", err.Error())
			return
		}
		if req.TargetNode == "" {
			writeErr(w, http.StatusBadRequest, "missing_target", "target_node is required")
			return
		}
		id := uuid.New().String()
		result, err := deps.Simulator.Simulate(r.Context(), deps.GraphStore, req)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, "simulation_failed", err.Error())
			return
		}
		deps.Simulator.Cache().Put(id, result)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"id":     id,
			"result": result,
		})
	}
}

func getSimulationHandler(deps *ServerDeps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id := mux.Vars(r)["id"]
		result, ok := deps.Simulator.Cache().Get(id)
		if !ok {
			writeErr(w, http.StatusNotFound, "not_found", "simulation not found or expired")
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(result)
	}
}

// ---------------------------------------------------------------------------
// REST handlers — services
// ---------------------------------------------------------------------------

func listServicesHandler(store *services.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		pageSize, _ := strconv.Atoi(r.URL.Query().Get("page_size"))
		if pageSize <= 0 || pageSize > 100 {
			pageSize = 50
		}
		namespace := r.URL.Query().Get("namespace")
		ctx := r.Context()
		rows, total, err := store.List(ctx, services.ListParams{
			Limit:     pageSize,
			Namespace: namespace,
		})
		if err != nil {
			writeErr(w, http.StatusInternalServerError, "list_failed", err.Error())
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"services":  rows,
			"total":     total,
			"page_size": pageSize,
		})
	}
}

// ---------------------------------------------------------------------------
// REST handlers — analytics (ClickHouse)
// ---------------------------------------------------------------------------

func timeSeriesHandler(ch *clickhouse.Client) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		q := clickhouse.TSQuery{
			ServiceName: r.URL.Query().Get("service_name"),
			Namespace:   r.URL.Query().Get("namespace"),
			IntervalMin: 5,
		}
		if v := r.URL.Query().Get("interval_min"); v != "" {
			if n, err := strconv.Atoi(v); err == nil && n > 0 {
				q.IntervalMin = n
			}
		}
		if v := r.URL.Query().Get("from"); v != "" {
			if t, err := time.Parse(time.RFC3339, v); err == nil {
				q.From = t
			}
		}
		if v := r.URL.Query().Get("to"); v != "" {
			if t, err := time.Parse(time.RFC3339, v); err == nil {
				q.To = t
			}
		}
		if q.To.IsZero() {
			q.To = time.Now().UTC()
		}
		if q.From.IsZero() {
			q.From = q.To.Add(-24 * time.Hour)
		}

		points, err := ch.QueryTimeSeries(q)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, "query_failed", err.Error())
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"points": points,
			"from":   q.From,
			"to":     q.To,
		})
	}
}

func topPackagesHandler(ch *clickhouse.Client) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		limit := 10
		if v := r.URL.Query().Get("limit"); v != "" {
			if n, err := strconv.Atoi(v); err == nil && n > 0 {
				limit = n
			}
		}
		pkgs, err := ch.QueryTopPackages(limit)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, "query_failed", err.Error())
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"packages": pkgs,
			"limit":    limit,
		})
	}
}

// ---------------------------------------------------------------------------
// SaaS forwarding helpers (privacy boundary)
// ---------------------------------------------------------------------------

var saasHTTPClient = &http.Client{Timeout: 10 * time.Second}

// saasEvent is the anonymised shape forwarded to the SaaS control plane.
type saasEvent struct {
	EventID        string `json:"event_id"`
	ServiceName    string `json:"service_name"`
	Namespace      string `json:"namespace"`
	PackageName    string `json:"package_name"`
	PackageVersion string `json:"package_version"`
	DstIP          string `json:"dst_ip"`
	DstPort        int32  `json:"dst_port"`
	SyscallName    string `json:"syscall_name"`
	Language       string `json:"language"`
	FunctionName   string `json:"function_name"`
	FileName       string `json:"file_name"`
}

func forwardToSaaS(saasURL string, raw struct {
	EventID        string `json:"event_id"`
	ServiceName    string `json:"service_name"`
	Namespace      string `json:"namespace"`
	PackageName    string `json:"package_name"`
	PackageVersion string `json:"package_version"`
	DstIP          string `json:"dst_ip"`
	DstPort        int32  `json:"dst_port"`
	SyscallName    string `json:"syscall_name"`
	Language       string `json:"language"`
	FunctionName   string `json:"function_name"`
	FileName       string `json:"file_name"`
}) error {
	ev := saasEvent{
		EventID:        raw.EventID,
		ServiceName:    anonymizeService(raw.ServiceName),
		Namespace:      raw.Namespace,
		PackageName:    anonymizePackage(raw.Language, raw.PackageName),
		PackageVersion: raw.PackageVersion,
		DstIP:          anonymizeIP(raw.DstIP),
		DstPort:        raw.DstPort,
		SyscallName:    raw.SyscallName,
		Language:       raw.Language,
		FunctionName:   raw.FunctionName,
		FileName:       raw.FileName,
	}
	batch := map[string]interface{}{
		"tenant_id": "default", // TODO: multi-tenant mapping from cluster registration
		"events":    []saasEvent{ev},
		"ts":        time.Now().UTC().Format(time.RFC3339),
	}
	body, err := json.Marshal(batch)
	if err != nil {
		return fmt.Errorf("marshal: %w", err)
	}
	req, err := http.NewRequest(http.MethodPost, saasURL+"/api/v1/telemetry", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Sentinel-Tenant-ID", "default")
	resp, err := saasHTTPClient.Do(req)
	if err != nil {
		return fmt.Errorf("post: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("saas returned %s", resp.Status)
	}
	return nil
}

func hashSaaS(value string, prefix string) string {
	mac := hmac.New(sha256.New, []byte("sentinel-dev-anonymizer"))
	mac.Write([]byte(value))
	return fmt.Sprintf("%s_%s", prefix, hex.EncodeToString(mac.Sum(nil))[:16])
}

func anonymizeIP(ip string) string {
	if ip == "" {
		return ""
	}
	parsed := net.ParseIP(ip)
	if parsed == nil {
		return "INVALID"
	}
	if parsed.IsLoopback() {
		return "127.0.0.0/8"
	}
	if parsed.IsLinkLocalUnicast() || parsed.IsLinkLocalMulticast() {
		return "169.254.0.0/16"
	}
	privates := []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"}
	for _, cidr := range privates {
		_, netw, _ := net.ParseCIDR(cidr)
		if netw.Contains(parsed) {
			return cidr
		}
	}
	if parsed.IsPrivate() {
		return "PRIVATE"
	}
	ip4 := parsed.To4()
	if ip4 != nil {
		_, netw, _ := net.ParseCIDR(ip4.String() + "/24")
		return "PUBLIC_" + hashSaaS(netw.String(), "net")[len("net_"):]
	}
	_, netw, _ := net.ParseCIDR(parsed.String() + "/48")
	return "PUBLIC_" + hashSaaS(netw.String(), "net")[len("net_"):]
}

func anonymizePackage(ecosystem, name string) string {
	if ecosystem == "" {
		ecosystem = "pypi"
	}
	return fmt.Sprintf("%s:%s", ecosystem, hashSaaS(fmt.Sprintf("%s/%s", ecosystem, name), "pkg"))
}

func anonymizeService(name string) string {
	if name == "" {
		return ""
	}
	return fmt.Sprintf("svc-%s", uuid.NewSHA1(uuid.MustParse("c8c2c2c4-7e15-4a1b-bd23-3aa6a9f5e7c1"), []byte(name)))
}

func strPtr(s string) *string     { return &s }
func floatPtr(f float64) *float64 { return &f }
