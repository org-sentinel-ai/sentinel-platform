package server

import (
	"encoding/json"
	"net/http"

	"github.com/gorilla/mux"
	"github.com/sentinel-ai/sentinel/control-plane/internal/policies"
)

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
