package clickhouse

import (
	"context"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"
)

func mustStartClickHouse(t *testing.T) (addr string, cleanup func()) {
	t.Helper()
	// Container-backed integration test: opt-in only so the default unit
	// `go test ./...` (the PR gate) stays fast and hermetic. The
	// `integration` CI job sets SENTINEL_INTEGRATION=1.
	if os.Getenv("SENTINEL_INTEGRATION") == "" {
		t.Skip("integration test; set SENTINEL_INTEGRATION=1 to run")
	}
	// testcontainers v0.40 PANICS (rather than returning an error) when no
	// Docker host is reachable — e.g. a dev laptop without rootless Docker.
	// Recover so the test skips cleanly off-CI instead of crashing the
	// whole package test binary. On CI (Docker present) this never fires.
	cleanup = func() {}
	defer func() {
		if r := recover(); r != nil {
			t.Skipf("docker / testcontainers unavailable: %v", r)
		}
	}()
	ctx := context.Background()

	req := testcontainers.ContainerRequest{
		Image:        "clickhouse/clickhouse-server:latest",
		ExposedPorts: []string{"9000/tcp", "8123/tcp"},
		Env: map[string]string{
			"CLICKHOUSE_USER":     "default",
			"CLICKHOUSE_PASSWORD": "default",
		},
		WaitingFor: wait.ForHTTP("/ping").WithPort("8123/tcp").WithStartupTimeout(2 * time.Minute),
	}
	container, err := testcontainers.GenericContainer(ctx, testcontainers.GenericContainerRequest{
		ContainerRequest: req,
		Started:          true,
	})
	if err != nil {
		t.Skipf("docker / testcontainers unavailable: %v", err)
	}

	host, _ := container.Host(ctx)
	port, _ := container.MappedPort(ctx, "9000")
	addr = fmt.Sprintf("%s:%s", host, port.Port())

	cleanup = func() {
		_ = container.Terminate(ctx)
	}
	return addr, cleanup
}

func TestClient_CreateEventsTable(t *testing.T) {
	addr, cleanup := mustStartClickHouse(t)
	defer cleanup()

	c, err := NewClientWithAuth(addr, "default", "default")
	if err != nil {
		t.Fatalf("new client: %v", err)
	}
	if err := c.CreateEventsTable(); err != nil {
		t.Fatalf("create table: %v", err)
	}
}

func TestClient_InsertAndQuery(t *testing.T) {
	addr, cleanup := mustStartClickHouse(t)
	defer cleanup()

	c, err := NewClientWithAuth(addr, "default", "default")
	if err != nil {
		t.Fatalf("new client: %v", err)
	}
	if err := c.CreateEventsTable(); err != nil {
		t.Fatalf("create table: %v", err)
	}

	now := time.Now().UTC().Truncate(time.Second)
	evt := EventRow{
		EventID:     "evt-001",
		Timestamp:   now,
		ServiceName: "payments",
		Namespace:   "prod",
		PackageName: "requests",
		DstIP:       "10.0.0.1",
		DstPort:     443,
		SyscallName: "connect",
		Severity:    "HIGH",
		Score:       0.95,
	}
	if err := c.InsertEvent(evt); err != nil {
		t.Fatalf("insert: %v", err)
	}

	// Time-series query should return one bucket.
	points, err := c.QueryTimeSeries(TSQuery{
		From:        now.Add(-time.Hour),
		To:          now.Add(time.Hour),
		IntervalMin: 5,
	})
	if err != nil {
		t.Fatalf("time-series query: %v", err)
	}
	if len(points) == 0 {
		t.Fatal("expected at least one time-series point")
	}
	if points[0].Count != 1 {
		t.Fatalf("expected count 1, got %d", points[0].Count)
	}

	// Top-packages query should return the inserted package.
	pkgs, err := c.QueryTopPackages(10)
	if err != nil {
		t.Fatalf("top-packages query: %v", err)
	}
	if len(pkgs) != 1 {
		t.Fatalf("expected 1 package stat, got %d", len(pkgs))
	}
	if pkgs[0].PackageName != "requests" {
		t.Fatalf("unexpected package name: %s", pkgs[0].PackageName)
	}
	if pkgs[0].EventCount != 1 {
		t.Fatalf("expected event count 1, got %d", pkgs[0].EventCount)
	}
}
