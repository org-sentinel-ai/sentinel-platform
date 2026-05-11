package policies

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Store persists SentinelPolicy documents in Postgres. The existing
// `policies` table is rich enough for the v1 schema — we use a subset of its
// columns and stash the original YAML payload in the `conditions` JSONB
// column so we can round-trip the spec exactly as written.
type Store struct {
	pool *pgxpool.Pool
}

func NewStore(pool *pgxpool.Pool) *Store {
	return &Store{pool: pool}
}

// AuditEntry captures a privileged change to a policy. Persisted into the
// shared `audit_log` table.
type AuditEntry struct {
	Actor       string
	Action      string // "create", "update", "delete"
	Before      *Policy
	After       *Policy
	Reason      string
}

// Upsert inserts or updates the policy keyed by metadata.name. The change is
// written within a single transaction along with an audit row so observers
// cannot see a half-applied state.
func (s *Store) Upsert(ctx context.Context, p *Policy, actor string) error {
	if err := p.Validate(); err != nil {
		return err
	}
	conditions, err := json.Marshal(map[string]interface{}{
		"apiVersion": p.APIVersion,
		"kind":       p.Kind,
		"metadata":   p.Metadata,
		"spec":       p.Spec,
	})
	if err != nil {
		return fmt.Errorf("marshal policy: %w", err)
	}

	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("begin tx: %w", err)
	}
	defer tx.Rollback(ctx)

	// Read existing for audit diff.
	before, _ := s.getTx(ctx, tx, p.Metadata.Name)

	const sqlText = `
		INSERT INTO policies (policy_id, name, description, action, conditions, enabled, created_by)
		VALUES ($1, $2, $3, $4, $5, true, $6)
		ON CONFLICT (policy_id) DO UPDATE
		SET name = EXCLUDED.name,
		    description = EXCLUDED.description,
		    action = EXCLUDED.action,
		    conditions = EXCLUDED.conditions,
		    updated_at = now()
	`
	if _, err := tx.Exec(ctx, sqlText,
		p.Metadata.Name, p.Metadata.Name, p.Spec.Reason,
		mapAction(p.Spec.Action), conditions, actor,
	); err != nil {
		return fmt.Errorf("upsert policy: %w", err)
	}

	// Audit row.
	beforeJSON, _ := json.Marshal(before)
	afterJSON, _ := json.Marshal(p)
	auditAction := "update"
	if before == nil {
		auditAction = "create"
	}
	if _, err := tx.Exec(ctx, `
		INSERT INTO audit_log (actor, action, resource_type, resource_id, before_state, after_state, reason)
		VALUES ($1, $2, 'policy', $3, $4, $5, $6)
	`, actor, auditAction, p.Metadata.Name, beforeJSON, afterJSON, p.Spec.Reason); err != nil {
		return fmt.Errorf("audit insert: %w", err)
	}

	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("commit: %w", err)
	}
	return nil
}

// Delete removes a policy by name and records an audit row.
func (s *Store) Delete(ctx context.Context, name string, actor string) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)

	before, _ := s.getTx(ctx, tx, name)
	if before == nil {
		return errors.New("policy not found")
	}

	if _, err := tx.Exec(ctx, "DELETE FROM policies WHERE policy_id = $1", name); err != nil {
		return fmt.Errorf("delete policy: %w", err)
	}

	beforeJSON, _ := json.Marshal(before)
	if _, err := tx.Exec(ctx, `
		INSERT INTO audit_log (actor, action, resource_type, resource_id, before_state)
		VALUES ($1, 'delete', 'policy', $2, $3)
	`, actor, name, beforeJSON); err != nil {
		return fmt.Errorf("audit insert: %w", err)
	}

	return tx.Commit(ctx)
}

// Get fetches a policy by metadata.name.
func (s *Store) Get(ctx context.Context, name string) (*Policy, error) {
	return s.getTx(ctx, s.pool, name)
}

// queryer is the minimal pgxpool/tx surface we need.
type queryer interface {
	QueryRow(ctx context.Context, sql string, args ...interface{}) pgx.Row
}

func (s *Store) getTx(ctx context.Context, q queryer, name string) (*Policy, error) {
	const sqlText = `SELECT conditions FROM policies WHERE policy_id = $1`
	var conditions pgtype.Text
	if err := q.QueryRow(ctx, sqlText, name).Scan(&conditions); err != nil {
		return nil, err
	}
	if !conditions.Valid {
		return nil, errors.New("policy has no conditions payload")
	}
	var p Policy
	if err := json.Unmarshal([]byte(conditions.String), &p); err != nil {
		return nil, fmt.Errorf("unmarshal policy: %w", err)
	}
	if p.Kind != "" && p.Kind != "SentinelPolicy" {
		return nil, errors.New("not a sentinel policy")
	}
	return &p, nil
}

// List returns every persisted policy.
func (s *Store) List(ctx context.Context) ([]*Policy, error) {
	rows, err := s.pool.Query(ctx, `SELECT conditions FROM policies WHERE conditions IS NOT NULL ORDER BY name`)
	if err != nil {
		return nil, fmt.Errorf("list policies: %w", err)
	}
	defer rows.Close()
	var out []*Policy
	for rows.Next() {
		var conditions pgtype.Text
		if err := rows.Scan(&conditions); err != nil {
			return nil, fmt.Errorf("scan: %w", err)
		}
		if !conditions.Valid {
			continue
		}
		var p Policy
		if err := json.Unmarshal([]byte(conditions.String), &p); err != nil {
			// Skip malformed rows but keep going.
			continue
		}
		if p.Kind != "" && p.Kind != "SentinelPolicy" {
			continue
		}
		out = append(out, &p)
	}
	return out, nil
}

// Sync persists a raw JSON document for non-SentinelPolicy CRD kinds.
// It stores in the same policies table but bypasses SentinelPolicy-specific
// validation so that BlastRadiusBudget and SafePinPolicy can coexist.
func (s *Store) Sync(ctx context.Context, name, kind string, conditions []byte, actor string) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("begin tx: %w", err)
	}
	defer tx.Rollback(ctx)

	const sqlText = `
		INSERT INTO policies (policy_id, name, description, action, conditions, enabled, created_by)
		VALUES ($1, $2, $3, $4, $5, true, $6)
		ON CONFLICT (policy_id) DO UPDATE
		SET name = EXCLUDED.name,
		    description = EXCLUDED.description,
		    action = EXCLUDED.action,
		    conditions = EXCLUDED.conditions,
		    updated_at = now()
	`
	desc := kind + " managed by CRD controller"
	action := "LOG"
	if _, err := tx.Exec(ctx, sqlText, name, name, desc, action, conditions, actor); err != nil {
		return fmt.Errorf("sync policy: %w", err)
	}
	return tx.Commit(ctx)
}

// GetSource returns the created_by value for a policy, used by the
// filesystem watcher to respect CRD precedence.
func (s *Store) GetSource(ctx context.Context, name string) (string, error) {
	var actor string
	err := s.pool.QueryRow(ctx, `SELECT created_by FROM policies WHERE policy_id = $1`, name).Scan(&actor)
	return actor, err
}

// PurgeExpired removes any policies whose expiresAt has passed. Called from
// the watcher's periodic sweep.
func (s *Store) PurgeExpired(ctx context.Context, now time.Time) (int, error) {
	all, err := s.List(ctx)
	if err != nil {
		return 0, err
	}
	count := 0
	for _, p := range all {
		if p.Expired(now) {
			if err := s.Delete(ctx, p.Metadata.Name, "system:expiry"); err == nil {
				count++
			}
		}
	}
	return count, nil
}

// mapAction translates the v1 SentinelPolicy action strings to the DB
// CHECK constraint values defined in migration 003_policies.up.sql.
func mapAction(a string) string {
	switch a {
	case ActionBlock:
		return "BLOCK"
	case ActionShadow:
		return "ALERT"
	default:
		return "LOG"
	}
}
