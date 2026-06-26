package server

import (
	"encoding/json"
	"net/http"
	"strconv"
	"time"

	"github.com/sentinel-ai/sentinel/control-plane/internal/audit"
)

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
