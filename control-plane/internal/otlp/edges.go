package otlp

import (
	"context"
	"fmt"
	"sync"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/sirupsen/logrus"
)

// Edge is a (src, dst, edge_type) triple with a running call count.
type Edge struct {
	Src      string
	Dst      string
	Type     string // "http" | "grpc" | "kafka" | "db"
	LastSeen time.Time
	Count    int64
}

// EdgeStore buffers edge upserts and flushes them on a tick so we don't write
// once per span. The 1-minute window matches the docstring in doc.go.
type EdgeStore struct {
	pool   *pgxpool.Pool
	log    *logrus.Entry
	window time.Duration

	mu     sync.Mutex
	buffer map[string]*Edge
}

func NewEdgeStore(pool *pgxpool.Pool) *EdgeStore {
	return &EdgeStore{
		pool:   pool,
		log:    logrus.WithField("component", "otlp-edges"),
		window: time.Minute,
		buffer: make(map[string]*Edge),
	}
}

// Record accumulates an edge in the in-memory buffer. It is safe to call from
// many goroutines.
func (s *EdgeStore) Record(e Edge) {
	if e.Src == "" || e.Dst == "" || e.Type == "" {
		return
	}
	key := e.Src + "|" + e.Dst + "|" + e.Type
	s.mu.Lock()
	defer s.mu.Unlock()
	if cur, ok := s.buffer[key]; ok {
		cur.Count++
		cur.LastSeen = e.LastSeen
		return
	}
	cp := e
	if cp.Count == 0 {
		cp.Count = 1
	}
	s.buffer[key] = &cp
}

// Run flushes buffered edges into Postgres every window. Cancellation of ctx
// triggers a final flush.
func (s *EdgeStore) Run(ctx context.Context) error {
	t := time.NewTicker(s.window)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			_ = s.Flush(context.Background())
			return ctx.Err()
		case <-t.C:
			if err := s.Flush(ctx); err != nil {
				s.log.WithError(err).Warn("flush failed")
			}
		}
	}
}

// Flush writes the current buffer to Postgres and resets it.
func (s *EdgeStore) Flush(ctx context.Context) error {
	s.mu.Lock()
	if len(s.buffer) == 0 {
		s.mu.Unlock()
		return nil
	}
	pending := s.buffer
	s.buffer = make(map[string]*Edge)
	s.mu.Unlock()

	const sqlText = `
		INSERT INTO service_edges (src_service, dst_service, edge_type, first_seen, last_seen, call_count_24h)
		VALUES ($1, $2, $3, now(), $4, $5)
		ON CONFLICT (src_service, dst_service, edge_type) DO UPDATE
		SET last_seen = EXCLUDED.last_seen,
		    call_count_24h = service_edges.call_count_24h + EXCLUDED.call_count_24h
	`
	for _, e := range pending {
		if _, err := s.pool.Exec(ctx, sqlText, e.Src, e.Dst, e.Type, e.LastSeen, e.Count); err != nil {
			return fmt.Errorf("upsert edge: %w", err)
		}
	}
	s.log.WithField("count", len(pending)).Debug("flushed edges")
	return nil
}
