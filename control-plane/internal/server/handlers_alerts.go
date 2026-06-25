package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"time"

	"github.com/google/uuid"
	"github.com/gorilla/mux"
	"github.com/sentinel-ai/sentinel/control-plane/internal/alerts"
)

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
