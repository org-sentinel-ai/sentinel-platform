package tenant

import (
	"context"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Tenant represents a customer workspace in the SaaS control plane.
type Tenant struct {
	ID        uuid.UUID `json:"id"`
	TenantID  string    `json:"tenant_id"`
	Name      string    `json:"name"`
	Email     string    `json:"email"`
	Plan      string    `json:"plan"`
	Status    string    `json:"status"`
	HMACKey   []byte    `json:"-"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

// Store provides CRUD operations for tenants backed by Postgres.
type Store struct {
	pool *pgxpool.Pool
}

// NewStore creates a Store.
func NewStore(pool *pgxpool.Pool) *Store {
	return &Store{pool: pool}
}

// Create persists a new tenant. It generates a UUID primary key if ID is zero.
func (s *Store) Create(ctx context.Context, t *Tenant) error {
	if t.ID == uuid.Nil {
		t.ID = uuid.New()
	}
	if t.TenantID == "" {
		return fmt.Errorf("tenant_id is required")
	}
	const sql = `
		INSERT INTO tenants (id, tenant_id, name, email, plan, status, hmac_key, created_at, updated_at)
		VALUES ($1, $2, $3, $4, $5, $6, COALESCE($7, gen_random_bytes(32)), $8, $9)
	`
	now := time.Now().UTC()
	_, err := s.pool.Exec(ctx, sql,
		t.ID, t.TenantID, t.Name, t.Email, t.Plan, t.Status, t.HMACKey, now, now,
	)
	if err != nil {
		return fmt.Errorf("tenant create: %w", err)
	}
	t.CreatedAt = now
	t.UpdatedAt = now
	return nil
}

// GetByTenantID fetches a tenant by its public tenant_id string.
func (s *Store) GetByTenantID(ctx context.Context, tenantID string) (*Tenant, error) {
	const sql = `
		SELECT id, tenant_id, name, email, plan, status, hmac_key, created_at, updated_at
		FROM tenants
		WHERE tenant_id = $1
	`
	var t Tenant
	row := s.pool.QueryRow(ctx, sql, tenantID)
	err := row.Scan(&t.ID, &t.TenantID, &t.Name, &t.Email, &t.Plan, &t.Status, &t.HMACKey, &t.CreatedAt, &t.UpdatedAt)
	if err != nil {
		return nil, fmt.Errorf("tenant get: %w", err)
	}
	return &t, nil
}

// List returns all tenants ordered by creation time.
func (s *Store) List(ctx context.Context) ([]*Tenant, error) {
	const sql = `
		SELECT id, tenant_id, name, email, plan, status, hmac_key, created_at, updated_at
		FROM tenants
		ORDER BY created_at DESC
	`
	rows, err := s.pool.Query(ctx, sql)
	if err != nil {
		return nil, fmt.Errorf("tenant list: %w", err)
	}
	defer rows.Close()

	var out []*Tenant
	for rows.Next() {
		var t Tenant
		if err := rows.Scan(&t.ID, &t.TenantID, &t.Name, &t.Email, &t.Plan, &t.Status, &t.HMACKey, &t.CreatedAt, &t.UpdatedAt); err != nil {
			return nil, fmt.Errorf("tenant scan: %w", err)
		}
		out = append(out, &t)
	}
	return out, rows.Err()
}

// Update modifies an existing tenant identified by tenant_id.
func (s *Store) Update(ctx context.Context, t *Tenant) error {
	if t.TenantID == "" {
		return fmt.Errorf("tenant_id is required")
	}
	const sql = `
		UPDATE tenants
		SET name = $1, email = $2, plan = $3, status = $4, updated_at = $5
		WHERE tenant_id = $6
	`
	now := time.Now().UTC()
	_, err := s.pool.Exec(ctx, sql, t.Name, t.Email, t.Plan, t.Status, now, t.TenantID)
	if err != nil {
		return fmt.Errorf("tenant update: %w", err)
	}
	t.UpdatedAt = now
	return nil
}

// Delete removes a tenant by tenant_id.
func (s *Store) Delete(ctx context.Context, tenantID string) error {
	const sql = `DELETE FROM tenants WHERE tenant_id = $1`
	_, err := s.pool.Exec(ctx, sql, tenantID)
	if err != nil {
		return fmt.Errorf("tenant delete: %w", err)
	}
	return nil
}
