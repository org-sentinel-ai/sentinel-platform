package alerts

import (
	"context"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Store provides CRUD + list operations for alerts.
type Store struct {
	pool *pgxpool.Pool
}

func NewStore(pool *pgxpool.Pool) *Store {
	return &Store{pool: pool}
}

// Alert mirrors the SQL schema.
type Alert struct {
	ID              string    `json:"id"`
	AlertID         string    `json:"alert_id"`
	CreatedAt       time.Time `json:"created_at"`
	ResolvedAt      *time.Time `json:"resolved_at,omitempty"`
	Severity        string    `json:"severity"`
	Status          string    `json:"status"`
	RuleID          *string   `json:"rule_id,omitempty"`
	RuleName        *string   `json:"rule_name,omitempty"`
	ServiceName     *string   `json:"service_name,omitempty"`
	Namespace       *string   `json:"namespace,omitempty"`
	PackageName     *string   `json:"package_name,omitempty"`
	PackageVersion  *string   `json:"package_version,omitempty"`
	AnomalyType     *string   `json:"anomaly_type,omitempty"`
	Score           *float64  `json:"score,omitempty"`
	Blocked         bool      `json:"blocked"`
	Drift           bool      `json:"drift"`
	SafePinPRURL    *string   `json:"safe_pin_pr_url,omitempty"`
	SafePinPRStatus *string   `json:"safe_pin_pr_status,omitempty"`
	PostMortemURL   *string   `json:"post_mortem_url,omitempty"`
	AssignedTo      *string   `json:"assigned_to,omitempty"`
	Notes           *string   `json:"notes,omitempty"`
}

type ListParams struct {
	Limit       int
	Status      string
	Severity    string
	ServiceName string
}

func (s *Store) List(ctx context.Context, p ListParams) ([]Alert, int, error) {
	where := "WHERE 1=1"
	args := []interface{}{}
	argIdx := 1

	if p.Status != "" {
		where += fmt.Sprintf(" AND status = $%d", argIdx)
		args = append(args, p.Status)
		argIdx++
	}
	if p.Severity != "" {
		where += fmt.Sprintf(" AND severity = $%d", argIdx)
		args = append(args, p.Severity)
		argIdx++
	}
	if p.ServiceName != "" {
		where += fmt.Sprintf(" AND service_name = $%d", argIdx)
		args = append(args, p.ServiceName)
		argIdx++
	}

	countQuery := "SELECT COUNT(*) FROM alerts " + where
	var total int
	if err := s.pool.QueryRow(ctx, countQuery, args...).Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("count alerts: %w", err)
	}

	query := fmt.Sprintf(
		"SELECT id, alert_id, created_at, resolved_at, severity, status, rule_id, rule_name, service_name, namespace, package_name, package_version, anomaly_type, score, blocked, safe_pin_pr_url, safe_pin_pr_status, post_mortem_url, assigned_to, notes FROM alerts %s ORDER BY created_at DESC LIMIT $%d",
		where, argIdx,
	)
	args = append(args, p.Limit)

	rows, err := s.pool.Query(ctx, query, args...)
	if err != nil {
		return nil, 0, fmt.Errorf("list alerts: %w", err)
	}
	defer rows.Close()

	var out []Alert
	for rows.Next() {
		var a Alert
		var resolvedAt pgtype.Timestamp
		var safePinPRURL, safePinPRStatus, postMortemURL, assignedTo, notes pgtype.Text
		var ruleID, ruleName, serviceName, namespace, packageName, packageVersion, anomalyType pgtype.Text
		var score pgtype.Float8
		err := rows.Scan(
			&a.ID, &a.AlertID, &a.CreatedAt, &resolvedAt, &a.Severity, &a.Status,
			&ruleID, &ruleName, &serviceName, &namespace, &packageName, &packageVersion,
			&anomalyType, &score, &a.Blocked, &safePinPRURL, &safePinPRStatus,
			&postMortemURL, &assignedTo, &notes,
		)
		if err != nil {
			return nil, 0, fmt.Errorf("scan alert: %w", err)
		}
		if resolvedAt.Valid { a.ResolvedAt = &resolvedAt.Time }
		if ruleID.Valid { a.RuleID = &ruleID.String }
		if ruleName.Valid { a.RuleName = &ruleName.String }
		if serviceName.Valid { a.ServiceName = &serviceName.String }
		if namespace.Valid { a.Namespace = &namespace.String }
		if packageName.Valid { a.PackageName = &packageName.String }
		if packageVersion.Valid { a.PackageVersion = &packageVersion.String }
		if anomalyType.Valid { a.AnomalyType = &anomalyType.String }
		if score.Valid { a.Score = &score.Float64 }
		if safePinPRURL.Valid { a.SafePinPRURL = &safePinPRURL.String }
		if safePinPRStatus.Valid { a.SafePinPRStatus = &safePinPRStatus.String }
		if postMortemURL.Valid { a.PostMortemURL = &postMortemURL.String }
		if assignedTo.Valid { a.AssignedTo = &assignedTo.String }
		if notes.Valid { a.Notes = &notes.String }
		out = append(out, a)
	}
	return out, total, nil
}

func (s *Store) GetByID(ctx context.Context, id string) (*Alert, error) {
	// Accept either UUID or alert_id
	query := `SELECT id, alert_id, created_at, resolved_at, severity, status, rule_id, rule_name, service_name, namespace, package_name, package_version, anomaly_type, score, blocked, safe_pin_pr_url, safe_pin_pr_status, post_mortem_url, assigned_to, notes FROM alerts WHERE id::text = $1 OR alert_id::text = $1`
	row := s.pool.QueryRow(ctx, query, id)
	var a Alert
	var resolvedAt pgtype.Timestamp
	var safePinPRURL, safePinPRStatus, postMortemURL, assignedTo, notes pgtype.Text
	var ruleID, ruleName, serviceName, namespace, packageName, packageVersion, anomalyType pgtype.Text
	var score pgtype.Float8
	err := row.Scan(
		&a.ID, &a.AlertID, &a.CreatedAt, &resolvedAt, &a.Severity, &a.Status,
		&ruleID, &ruleName, &serviceName, &namespace, &packageName, &packageVersion,
		&anomalyType, &score, &a.Blocked, &safePinPRURL, &safePinPRStatus,
		&postMortemURL, &assignedTo, &notes,
	)
	if err != nil {
		return nil, fmt.Errorf("get alert: %w", err)
	}
	if resolvedAt.Valid { a.ResolvedAt = &resolvedAt.Time }
	if ruleID.Valid { a.RuleID = &ruleID.String }
	if ruleName.Valid { a.RuleName = &ruleName.String }
	if serviceName.Valid { a.ServiceName = &serviceName.String }
	if namespace.Valid { a.Namespace = &namespace.String }
	if packageName.Valid { a.PackageName = &packageName.String }
	if packageVersion.Valid { a.PackageVersion = &packageVersion.String }
	if anomalyType.Valid { a.AnomalyType = &anomalyType.String }
	if score.Valid { a.Score = &score.Float64 }
	if safePinPRURL.Valid { a.SafePinPRURL = &safePinPRURL.String }
	if safePinPRStatus.Valid { a.SafePinPRStatus = &safePinPRStatus.String }
	if postMortemURL.Valid { a.PostMortemURL = &postMortemURL.String }
	if assignedTo.Valid { a.AssignedTo = &assignedTo.String }
	if notes.Valid { a.Notes = &notes.String }
	return &a, nil
}

func (s *Store) UpdateStatus(ctx context.Context, id string, status string) error {
	query := `UPDATE alerts SET status = $1, resolved_at = CASE WHEN $1 = 'RESOLVED' THEN now() ELSE resolved_at END WHERE id::text = $2 OR alert_id::text = $2`
	_, err := s.pool.Exec(ctx, query, status, id)
	if err != nil {
		return fmt.Errorf("update alert status: %w", err)
	}
	return nil
}

func (s *Store) Create(ctx context.Context, a *Alert) error {
	query := `INSERT INTO alerts (alert_id, severity, status, rule_id, rule_name, service_name, namespace, package_name, package_version, anomaly_type, score, blocked, drift) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13) RETURNING id`
	err := s.pool.QueryRow(ctx, query,
		a.AlertID, a.Severity, a.Status, a.RuleID, a.RuleName,
		a.ServiceName, a.Namespace, a.PackageName, a.PackageVersion,
		a.AnomalyType, a.Score, a.Blocked, a.Drift,
	).Scan(&a.ID)
	if err != nil {
		return fmt.Errorf("create alert: %w", err)
	}
	return nil
}
