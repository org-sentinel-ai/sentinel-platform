//go:build integration
// +build integration

// Integration test: spin up Postgres via Testcontainers-go, apply migrations,
// POST a synthetic OTLP/HTTP trace at the handler, then read the resulting
// edges out of the service_edges table.
//
// Run with:  go test -tags=integration ./control-plane/...
//
// The build tag keeps this out of the default `go test ./...` so that the
// suite stays fast and stable when Docker is unavailable. Testcontainers-go
// is intentionally hidden behind the tag to avoid pulling it into the main
// dependency closure when it isn't needed.
package controlplane_test

import (
	"context"
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"bytes"
	"net/http"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/sentinel-ai/sentinel/control-plane/internal/db"
	"github.com/sentinel-ai/sentinel/control-plane/internal/otlp"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"
	collectortrace "go.opentelemetry.io/proto/otlp/collector/trace/v1"
	commonv1 "go.opentelemetry.io/proto/otlp/common/v1"
	resourcev1 "go.opentelemetry.io/proto/otlp/resource/v1"
	tracev1 "go.opentelemetry.io/proto/otlp/trace/v1"
	"google.golang.org/protobuf/proto"
)

func TestOTLPIngestIntegration(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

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
	pgC, err := testcontainers.GenericContainer(ctx, testcontainers.GenericContainerRequest{
		ContainerRequest: req,
		Started:          true,
	})
	if err != nil {
		t.Skipf("docker / testcontainers unavailable: %v", err)
	}
	defer pgC.Terminate(ctx)

	host, _ := pgC.Host(ctx)
	port, _ := pgC.MappedPort(ctx, "5432")
	dsn := fmt.Sprintf("postgres://sentinel:sentinel@%s:%s/sentinel?sslmode=disable", host, port.Port())

	if err := db.Migrate(dsn, "./migrations"); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatalf("pool: %v", err)
	}
	defer pool.Close()

	edges := otlp.NewEdgeStore(pool)
	h := otlp.NewHandler(edges)
	ts := httptest.NewServer(h)
	defer ts.Close()

	// Build a synthetic OTLP trace: frontend → auth (HTTP).
	trace := &collectortrace.ExportTraceServiceRequest{
		ResourceSpans: []*tracev1.ResourceSpans{
			{
				Resource: &resourcev1.Resource{
					Attributes: []*commonv1.KeyValue{kv("service.name", "frontend")},
				},
				ScopeSpans: []*tracev1.ScopeSpans{{
					Spans: []*tracev1.Span{
						{
							Name: "GET /api/v1/auth",
							Attributes: []*commonv1.KeyValue{
								kv("http.method", "GET"),
								kv("http.url", "http://auth.svc:8080/v1/users/me"),
							},
						},
					},
				}},
			},
		},
	}
	body, err := proto.Marshal(trace)
	if err != nil {
		t.Fatalf("marshal trace: %v", err)
	}

	resp, err := http.Post(ts.URL+"/v1/traces", "application/x-protobuf", bytes.NewReader(body))
	if err != nil {
		t.Fatalf("POST /v1/traces: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("status = %d", resp.StatusCode)
	}

	if err := edges.Flush(ctx); err != nil {
		t.Fatalf("flush: %v", err)
	}

	row := pool.QueryRow(ctx, `SELECT src_service, dst_service, edge_type FROM service_edges`)
	var src, dst, kind string
	if err := row.Scan(&src, &dst, &kind); err != nil {
		t.Fatalf("read edge: %v", err)
	}
	if src != "frontend" || !strings.Contains(dst, "auth") || kind != "http" {
		t.Fatalf("unexpected edge: %q -> %q (%q)", src, dst, kind)
	}
}

func kv(k, v string) *commonv1.KeyValue {
	return &commonv1.KeyValue{Key: k, Value: &commonv1.AnyValue{Value: &commonv1.AnyValue_StringValue{StringValue: v}}}
}
