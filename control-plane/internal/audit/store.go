package audit

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Entry mirrors a row in audit_log.
type Entry struct {
	ID           string          `json:"id"`
	Timestamp    time.Time       `json:"timestamp"`
	Actor        string          `json:"actor"`
	Action       string          `json:"action"`
	ResourceType string          `json:"resource_type"`
	ResourceID   string          `json:"resource_id"`
	Reason       *string         `json:"reason,omitempty"`
	Before       json.RawMessage `json:"before_state,omitempty"`
	After        json.RawMessage `json:"after_state,omitempty"`
}

// Store wraps the pgx pool.
type Store struct {
	pool *pgxpool.Pool
}

func NewStore(pool *pgxpool.Pool) *Store {
	return &Store{pool: pool}
}

// Query parameters for the API.
type ListParams struct {
	Since *time.Time
	Actor string
	Limit int
}

// List returns audit log entries newest-first.
func (s *Store) List(ctx context.Context, p ListParams) ([]Entry, error) {
	if p.Limit <= 0 || p.Limit > 500 {
		p.Limit = 100
	}
	where := "WHERE 1=1"
	args := []interface{}{}
	idx := 1
	if p.Since != nil {
		where += fmt.Sprintf(" AND timestamp >= $%d", idx)
		args = append(args, *p.Since)
		idx++
	}
	if p.Actor != "" {
		where += fmt.Sprintf(" AND actor = $%d", idx)
		args = append(args, p.Actor)
		idx++
	}
	q := fmt.Sprintf(`
		SELECT id, timestamp, actor, action, resource_type, resource_id, reason, before_state, after_state
		FROM audit_log %s
		ORDER BY timestamp DESC
		LIMIT $%d
	`, where, idx)
	args = append(args, p.Limit)

	rows, err := s.pool.Query(ctx, q, args...)
	if err != nil {
		return nil, fmt.Errorf("query audit: %w", err)
	}
	defer rows.Close()
	var out []Entry
	for rows.Next() {
		var e Entry
		var reason pgtype.Text
		var before, after pgtype.Text
		if err := rows.Scan(&e.ID, &e.Timestamp, &e.Actor, &e.Action,
			&e.ResourceType, &e.ResourceID, &reason, &before, &after); err != nil {
			return nil, fmt.Errorf("scan audit row: %w", err)
		}
		if reason.Valid {
			s := reason.String
			e.Reason = &s
		}
		if before.Valid {
			e.Before = json.RawMessage(before.String)
		}
		if after.Valid {
			e.After = json.RawMessage(after.String)
		}
		out = append(out, e)
	}
	return out, nil
}

// Write inserts a single audit row. Most callers write via their own
// transactions; this is the convenience path for one-off entries (e.g. a
// manual block action from the dashboard).
func (s *Store) Write(ctx context.Context, e Entry) error {
	_, err := s.pool.Exec(ctx, `
		INSERT INTO audit_log (actor, action, resource_type, resource_id, before_state, after_state, reason)
		VALUES ($1, $2, $3, $4, $5, $6, $7)
	`, e.Actor, e.Action, e.ResourceType, e.ResourceID, e.Before, e.After, e.Reason)
	if err != nil {
		return fmt.Errorf("write audit: %w", err)
	}
	return nil
}
