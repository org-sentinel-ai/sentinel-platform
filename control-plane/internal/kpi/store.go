package kpi

import (
	"context"
	"fmt"

	"github.com/jackc/pgx/v5/pgxpool"
)

// Store provides SQL-backed KPI queries.
type Store struct {
	pool *pgxpool.Pool
}

// NewStore constructs a Store backed by the provided pool.
func NewStore(pool *pgxpool.Pool) *Store {
	return &Store{pool: pool}
}

// Metrics is the JSON response shape for GET /api/v1/kpis.
type Metrics struct {
	PRsMergedWithin7DaysPct       float64 `json:"prs_merged_within_7_days_pct"`
	KillsFlaggedPreInstallPct     float64 `json:"kills_flagged_pre_install_pct"`
	PreCVECount                   int64   `json:"pre_cve_count"`
	AvgInstallToFirstKillDays     float64 `json:"avg_install_to_first_kill_days"`
}

// GetMetrics runs the four KPI queries in a single transaction.
func (s *Store) GetMetrics(ctx context.Context) (*Metrics, error) {
	var m Metrics

	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return nil, fmt.Errorf("begin tx: %w", err)
	}
	defer tx.Rollback(ctx)

	// 1. % Safe-Pin PRs merged within 7 days.
	if err := tx.QueryRow(ctx, `
		SELECT COALESCE(
			COUNT(*) FILTER (WHERE merged_at IS NOT NULL AND merged_at <= opened_at + INTERVAL '7 days')::float
			/ NULLIF(COUNT(*), 0) * 100,
			0
		) FROM safe_pin_prs WHERE opened_at IS NOT NULL
	`).Scan(&m.PRsMergedWithin7DaysPct); err != nil {
		return nil, fmt.Errorf("prs_merged query: %w", err)
	}

	// 2. % runtime kills where the package was also flagged pre-install.
	if err := tx.QueryRow(ctx, `
		SELECT COALESCE(
			COUNT(DISTINCT a.id) FILTER (WHERE sf.id IS NOT NULL)::float
			/ NULLIF(COUNT(DISTINCT a.id), 0) * 100,
			0
		)
		FROM alerts a
		LEFT JOIN scan_findings sf
			ON a.package_name = sf.package AND a.package_version = sf.version
		WHERE a.blocked = true
	`).Scan(&m.KillsFlaggedPreInstallPct); err != nil {
		return nil, fmt.Errorf("kills_flagged query: %w", err)
	}

	// 3. Pre-CVE count.
	if err := tx.QueryRow(ctx, `
		SELECT COUNT(*) FROM scan_findings WHERE osv_known_at_scan = false
	`).Scan(&m.PreCVECount); err != nil {
		return nil, fmt.Errorf("pre_cve query: %w", err)
	}

	// 4. Average days from agent install to first true-positive kill.
	if err := tx.QueryRow(ctx, `
		SELECT COALESCE(AVG(first_kill_days), 0)
		FROM (
			SELECT EXTRACT(EPOCH FROM (MIN(a.created_at) - i.installed_at)) / 86400.0 AS first_kill_days
			FROM agent_installs i
			LEFT JOIN alerts a ON a.blocked = true AND a.created_at >= i.installed_at
			GROUP BY i.id
			HAVING MIN(a.created_at) IS NOT NULL
		) sub
	`).Scan(&m.AvgInstallToFirstKillDays); err != nil {
		return nil, fmt.Errorf("install_to_kill query: %w", err)
	}

	if err := tx.Commit(ctx); err != nil {
		return nil, fmt.Errorf("commit tx: %w", err)
	}
	return &m, nil
}
