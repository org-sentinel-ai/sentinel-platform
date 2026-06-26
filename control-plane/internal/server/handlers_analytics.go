package server

import (
	"encoding/json"
	"net/http"
	"strconv"
	"time"

	"github.com/sentinel-ai/sentinel/control-plane/internal/clickhouse"
)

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
