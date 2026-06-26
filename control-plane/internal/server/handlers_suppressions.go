package server

import (
	"encoding/json"
	"net/http"

	"github.com/gorilla/mux"
	"github.com/sentinel-ai/sentinel/control-plane/internal/suppressions"
)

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
