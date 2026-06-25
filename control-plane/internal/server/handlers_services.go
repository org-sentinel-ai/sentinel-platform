package server

import (
	"encoding/json"
	"net/http"
	"strconv"

	"github.com/sentinel-ai/sentinel/control-plane/internal/services"
)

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
