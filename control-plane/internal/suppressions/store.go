package suppressions

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Scope enumerates the dimensions a suppression rule can target.
const (
	ScopeService = "service"
	ScopePackage = "package"
	ScopeDstIP   = "dst_ip"
)

// Store manages alert suppression rules.
type Store struct {
	pool *pgxpool.Pool
}

func NewStore(pool *pgxpool.Pool) *Store {
	return &Store{pool: pool}
}

// Rule defines when an alert should be suppressed. The Scope/Value pair is
// the primary match dimension; we keep the legacy multi-field fields below
// for backwards compatibility with the existing migration.
type Rule struct {
	ID         string     `json:"id"`
	RuleID     string     `json:"rule_id"`
	CreatedAt  time.Time  `json:"created_at"`
	ExpiresAt  *time.Time `json:"expires_at,omitempty"`
	CreatedBy  string     `json:"created_by"`
	Reason     string     `json:"reason,omitempty"`
	Scope      string     `json:"scope"`
	Value      string     `json:"value"`
}

// IsSuppressed returns true if any active rule matches the given event. We
// match on the rule scope (the v1 PRD scope) plus the legacy multi-field
// columns that already exist in the migration.
func (s *Store) IsSuppressed(
	ctx context.Context,
	serviceName, namespace, packageName, dstIP string,
	dstPort int32,
) (bool, error) {
	const q = `
		SELECT COUNT(*) FROM suppressions
		WHERE (expires_at IS NULL OR expires_at > now())
		  AND (
		      (service_name IS NULL OR service_name = $1)
		  AND (namespace IS NULL OR namespace = $2)
		  AND (package_name IS NULL OR package_name = $3)
		  AND (dst_ip IS NULL OR dst_ip = $4)
		  AND (dst_port IS NULL OR dst_port = $5)
		  )
	`
	var count int
	if err := s.pool.QueryRow(ctx, q,
		serviceName, namespace, packageName, dstIP, dstPort,
	).Scan(&count); err != nil {
		return false, fmt.Errorf("check suppression: %w", err)
	}
	return count > 0, nil
}

// Create inserts a new rule. If r.RuleID is empty a UUID is allocated.
func (s *Store) Create(ctx context.Context, r *Rule) error {
	if r.RuleID == "" {
		r.RuleID = uuid.New().String()
	}
	// Map (Scope, Value) onto the dedicated column.
	var service, pkg, ip *string
	switch r.Scope {
	case ScopeService:
		service = &r.Value
	case ScopePackage:
		pkg = &r.Value
	case ScopeDstIP:
		ip = &r.Value
	default:
		return fmt.Errorf("unknown scope %q (want service|package|dst_ip)", r.Scope)
	}
	const sqlText = `
		INSERT INTO suppressions
		    (rule_id, expires_at, created_by, reason, service_name, package_name, dst_ip)
		VALUES ($1, $2, $3, $4, $5, $6, $7)
		RETURNING id, created_at
	`
	if err := s.pool.QueryRow(ctx, sqlText,
		r.RuleID, r.ExpiresAt, r.CreatedBy, r.Reason, service, pkg, ip,
	).Scan(&r.ID, &r.CreatedAt); err != nil {
		return fmt.Errorf("insert suppression: %w", err)
	}

	// Audit row — best-effort.
	after, _ := json.Marshal(r)
	_, _ = s.pool.Exec(ctx, `
		INSERT INTO audit_log (actor, action, resource_type, resource_id, after_state, reason)
		VALUES ($1, 'create', 'suppression', $2, $3, $4)
	`, r.CreatedBy, r.RuleID, after, r.Reason)
	return nil
}

// Delete removes a rule by RuleID and emits an audit row.
func (s *Store) Delete(ctx context.Context, ruleID string, actor string) error {
	// Read before for audit.
	var before json.RawMessage
	if err := s.pool.QueryRow(ctx, `
		SELECT row_to_json(s) FROM suppressions s WHERE rule_id = $1
	`, ruleID).Scan(&before); err != nil {
		return fmt.Errorf("not found: %w", err)
	}
	if _, err := s.pool.Exec(ctx, `DELETE FROM suppressions WHERE rule_id = $1`, ruleID); err != nil {
		return fmt.Errorf("delete suppression: %w", err)
	}
	_, _ = s.pool.Exec(ctx, `
		INSERT INTO audit_log (actor, action, resource_type, resource_id, before_state)
		VALUES ($1, 'delete', 'suppression', $2, $3)
	`, actor, ruleID, before)
	return nil
}

// List returns every active suppression rule.
func (s *Store) List(ctx context.Context) ([]Rule, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT id, rule_id, created_at, expires_at, created_by, reason,
		       service_name, package_name, dst_ip
		FROM suppressions
		WHERE expires_at IS NULL OR expires_at > now()
		ORDER BY created_at DESC
	`)
	if err != nil {
		return nil, fmt.Errorf("list suppressions: %w", err)
	}
	defer rows.Close()
	var out []Rule
	for rows.Next() {
		var r Rule
		var expires pgtype.Timestamptz
		var service, pkg, ip pgtype.Text
		var reason pgtype.Text
		if err := rows.Scan(&r.ID, &r.RuleID, &r.CreatedAt, &expires, &r.CreatedBy, &reason,
			&service, &pkg, &ip); err != nil {
			return nil, fmt.Errorf("scan: %w", err)
		}
		if expires.Valid {
			t := expires.Time
			r.ExpiresAt = &t
		}
		if reason.Valid {
			r.Reason = reason.String
		}
		switch {
		case service.Valid:
			r.Scope = ScopeService
			r.Value = service.String
		case pkg.Valid:
			r.Scope = ScopePackage
			r.Value = pkg.String
		case ip.Valid:
			r.Scope = ScopeDstIP
			r.Value = ip.String
		}
		out = append(out, r)
	}
	return out, nil
}

// Matches reports whether any of the provided rules covers the given event.
// Exposed for testing — production code calls IsSuppressed against the DB.
func Matches(rules []Rule, service, pkg, dstIP string) bool {
	for _, r := range rules {
		if r.ExpiresAt != nil && r.ExpiresAt.Before(time.Now()) {
			continue
		}
		switch r.Scope {
		case ScopeService:
			if r.Value == service {
				return true
			}
		case ScopePackage:
			if r.Value == pkg {
				return true
			}
		case ScopeDstIP:
			if r.Value == dstIP {
				return true
			}
		}
	}
	return false
}
