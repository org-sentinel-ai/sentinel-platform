package services

import (
	"context"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"
)

type Store struct {
	pool *pgxpool.Pool
}

func NewStore(pool *pgxpool.Pool) *Store {
	return &Store{pool: pool}
}

type Service struct {
	ID               string     `json:"service_id"`
	ServiceName      string     `json:"service_name"`
	Namespace        string     `json:"namespace"`
	ClusterName      *string    `json:"cluster_name,omitempty"`
	PrimaryLanguage  *string    `json:"primary_language,omitempty"`
	Languages        []string   `json:"languages"`
	PodNames         []string   `json:"pod_names"`
	NodeNames        []string   `json:"node_names"`
	DeploymentName   *string    `json:"deployment_name,omitempty"`
	Dependencies     []map[string]interface{} `json:"dependencies"`
	ObservedCapabilities []string `json:"observed_capabilities"`
	RiskScore        *float64   `json:"risk_score,omitempty"`
	OpenAlertCount   int        `json:"open_alert_count"`
	FirstSeen        time.Time  `json:"first_seen"`
	LastSeen         *time.Time `json:"last_seen,omitempty"`
}

type ListParams struct {
	Limit     int
	Namespace string
}

func (s *Store) List(ctx context.Context, p ListParams) ([]Service, int, error) {
	where := "WHERE 1=1"
	args := []interface{}{}
	argIdx := 1

	if p.Namespace != "" {
		where += fmt.Sprintf(" AND namespace = $%d", argIdx)
		args = append(args, p.Namespace)
		argIdx++
	}

	countQuery := "SELECT COUNT(*) FROM services " + where
	var total int
	if err := s.pool.QueryRow(ctx, countQuery, args...).Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("count services: %w", err)
	}

	query := fmt.Sprintf(
		"SELECT service_id, service_name, namespace, cluster_name, primary_language, languages, pod_names, node_names, deployment_name, dependencies, observed_capabilities, risk_score, open_alert_count, first_seen, last_seen FROM services %s ORDER BY last_seen DESC NULLS LAST LIMIT $%d",
		where, argIdx,
	)
	args = append(args, p.Limit)

	rows, err := s.pool.Query(ctx, query, args...)
	if err != nil {
		return nil, 0, fmt.Errorf("list services: %w", err)
	}
	defer rows.Close()

	var out []Service
	for rows.Next() {
		var svc Service
		var clusterName, primaryLanguage, deploymentName pgtype.Text
		var riskScore pgtype.Float8
		var lastSeen pgtype.Timestamp
		err := rows.Scan(
			&svc.ID, &svc.ServiceName, &svc.Namespace, &clusterName, &primaryLanguage,
			&svc.Languages, &svc.PodNames, &svc.NodeNames, &deploymentName,
			&svc.Dependencies, &svc.ObservedCapabilities, &riskScore,
			&svc.OpenAlertCount, &svc.FirstSeen, &lastSeen,
		)
		if err != nil {
			return nil, 0, fmt.Errorf("scan service: %w", err)
		}
		if clusterName.Valid { svc.ClusterName = &clusterName.String }
		if primaryLanguage.Valid { svc.PrimaryLanguage = &primaryLanguage.String }
		if deploymentName.Valid { svc.DeploymentName = &deploymentName.String }
		if riskScore.Valid { svc.RiskScore = &riskScore.Float64 }
		if lastSeen.Valid { svc.LastSeen = &lastSeen.Time }
		out = append(out, svc)
	}
	return out, total, nil
}
