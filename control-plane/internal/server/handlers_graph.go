package server

import (
	"encoding/json"
	"net/http"
	"strconv"

	"github.com/google/uuid"
	"github.com/gorilla/mux"
	"github.com/sentinel-ai/sentinel/control-plane/internal/simulator"
)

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
