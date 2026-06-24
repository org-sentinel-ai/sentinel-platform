package kpi

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/sentinel-ai/sentinel/control-plane/internal/db"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"
)

func dockerAvailable() bool {
	cmd := exec.Command("docker", "info")
	return cmd.Run() == nil
}

func mustStartPostgres(t *testing.T) (string, func()) {
	t.Helper()
	ctx := context.Background()

	// Container-backed integration test: opt-in only, so the default unit
	// `go test ./...` (the PR gate) stays fast and hermetic. The
	// `integration` CI job sets SENTINEL_INTEGRATION=1.
	if os.Getenv("SENTINEL_INTEGRATION") == "" {
		t.Skip("integration test; set SENTINEL_INTEGRATION=1 to run")
	}
	if !dockerAvailable() {
		t.Skip("docker unavailable")
	}

	req := testcontainers.ContainerRequest{
		Image:        "postgres:16-alpine",
		ExposedPorts: []string{"5432/tcp"},
		Env: map[string]string{
			"POSTGRES_USER":     "sentinel",
			"POSTGRES_PASSWORD": "sentinel",
			"POSTGRES_DB":       "sentinel",
		},
		WaitingFor: wait.ForLog("database system is ready to accept connections").WithOccurrence(2),
	}
	container, err := testcontainers.GenericContainer(ctx, testcontainers.GenericContainerRequest{
		ContainerRequest: req,
		Started:          true,
	})
	if err != nil {
		t.Skipf("testcontainers unavailable: %v", err)
	}

	host, _ := container.Host(ctx)
	port, _ := container.MappedPort(ctx, "5432")
	dsn := fmt.Sprintf("postgres://sentinel:sentinel@%s:%s/sentinel?sslmode=disable", host, port.Port())

	cleanup := func() {
		_ = container.Terminate(ctx)
	}
	return dsn, cleanup
}

func TestStore_GetMetrics(t *testing.T) {
	dsn, cleanup := mustStartPostgres(t)
	defer cleanup()

	ctx := context.Background()
	// migrations live at control-plane/migrations — two levels up from
	// control-plane/internal/kpi, not three.
	if err := db.Migrate(dsn, "../../migrations"); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatalf("pool: %v", err)
	}
	defer pool.Close()

	store := NewStore(pool)

	// Seed agent_installs.
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	for _, cluster := range []string{"c1", "c2", "c3"} {
		_, err := pool.Exec(ctx,
			`INSERT INTO agent_installs (installed_at, cluster_id) VALUES ($1, $2)`,
			now, cluster)
		if err != nil {
			t.Fatalf("seed agent_installs: %v", err)
		}
	}

	// Seed scan_findings.
	// Two pre-CVE findings (osv_known_at_scan = false), one known.
	findings := []struct {
		pkg      string
		version  string
		osvKnown bool
	}{
		{"malicious-x", "1.0.0", false},
		{"malicious-y", "2.0.0", false},
		{"known-cve", "3.0.0", true},
	}
	for _, f := range findings {
		_, err := pool.Exec(ctx,
			`INSERT INTO scan_findings (scan_id, package, version, severity, osv_known_at_scan) VALUES ($1, $2, $3, $4, $5)`,
			"scan-001", f.pkg, f.version, "HIGH", f.osvKnown)
		if err != nil {
			t.Fatalf("seed scan_findings: %v", err)
		}
	}

	// Seed safe_pin_prs.
	// 2 merged within 7 days, 1 merged after 7 days, 1 not merged.
	prs := []struct {
		alertID  string
		opened   time.Time
		merged   *time.Time
	}{
		{"a1", now.Add(24 * time.Hour), ptr(now.Add(2 * 24 * time.Hour))},
		{"a2", now.Add(24 * time.Hour), ptr(now.Add(5 * 24 * time.Hour))},
		{"a3", now.Add(24 * time.Hour), ptr(now.Add(10 * 24 * time.Hour))},
		{"a4", now.Add(24 * time.Hour), nil},
	}
	for _, pr := range prs {
		_, err := pool.Exec(ctx,
			`INSERT INTO safe_pin_prs (alert_id, opened_at, merged_at) VALUES ($1, $2, $3)`,
			pr.alertID, pr.opened, pr.merged)
		if err != nil {
			t.Fatalf("seed safe_pin_prs: %v", err)
		}
	}

	// Seed alerts.
	// Two blocked kills for packages that were flagged pre-install,
	// one blocked kill for a package not flagged,
	// one non-blocked alert.
	alerts := []struct {
		alertID   string
		blocked   bool
		pkg       string
		version   string
		createdAt time.Time
	}{
		{"kill-1", true, "malicious-x", "1.0.0", now.Add(7 * 24 * time.Hour)},
		{"kill-2", true, "malicious-y", "2.0.0", now.Add(10 * 24 * time.Hour)},
		{"kill-3", true, "unknown-z", "9.9.9", now.Add(14 * 24 * time.Hour)},
		{"alert-1", false, "malicious-x", "1.0.0", now.Add(7 * 24 * time.Hour)},
	}
	for _, a := range alerts {
		_, err := pool.Exec(ctx,
			`INSERT INTO alerts (alert_id, severity, status, package_name, package_version, blocked, created_at) VALUES ($1, $2, $3, $4, $5, $6, $7)`,
			a.alertID, "HIGH", "OPEN", a.pkg, a.version, a.blocked, a.createdAt)
		if err != nil {
			t.Fatalf("seed alerts: %v", err)
		}
	}

	m, err := store.GetMetrics(ctx)
	if err != nil {
		t.Fatalf("GetMetrics: %v", err)
	}

	// 2 out of 4 PRs merged within 7 days = 50%
	if m.PRsMergedWithin7DaysPct != 50.0 {
		t.Errorf("PRsMergedWithin7DaysPct = %f, want 50.0", m.PRsMergedWithin7DaysPct)
	}

	// 2 out of 3 blocked kills flagged pre-install ≈ 66.666...
	// Use a small epsilon for float comparison.
	if m.KillsFlaggedPreInstallPct < 66.6 || m.KillsFlaggedPreInstallPct > 66.7 {
		t.Errorf("KillsFlaggedPreInstallPct = %f, want ~66.67", m.KillsFlaggedPreInstallPct)
	}

	// 2 pre-CVE findings.
	if m.PreCVECount != 2 {
		t.Errorf("PreCVECount = %d, want 2", m.PreCVECount)
	}

	// Install at 2026-01-01, first kills at 7 and 10 days later.
	// Only c1 and c2 have kills (c3's first kill is at 14 days).
	// Wait, all three clusters have the same installed_at. The first kill across
	// all clusters after install is at 7 days. So every cluster's first kill is
	// 7 days. Average = 7.
	if m.AvgInstallToFirstKillDays < 6.9 || m.AvgInstallToFirstKillDays > 7.1 {
		t.Errorf("AvgInstallToFirstKillDays = %f, want ~7.0", m.AvgInstallToFirstKillDays)
	}
}

func ptr(t time.Time) *time.Time {
	return &t
}
