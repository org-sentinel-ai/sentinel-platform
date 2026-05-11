// Package clickhouse provides a thin wrapper around clickhouse-go/v2 for
// Sentinel event-time analytics. It is optional — when CLICKHOUSE_ADDR is
// unset the control plane continues to work with Postgres only.
package clickhouse

import (
	"context"
	"fmt"
	"time"

	"github.com/ClickHouse/clickhouse-go/v2"
	"github.com/ClickHouse/clickhouse-go/v2/lib/driver"
	"github.com/sirupsen/logrus"
)

// EventRow is a flattened event suitable for OLAP aggregation.
type EventRow struct {
	EventID     string    `json:"event_id"`
	Timestamp   time.Time `json:"timestamp"`
	ServiceName string    `json:"service_name"`
	Namespace   string    `json:"namespace"`
	PackageName string    `json:"package_name"`
	DstIP       string    `json:"dst_ip"`
	DstPort     int32     `json:"dst_port"`
	SyscallName string    `json:"syscall_name"`
	Severity    string    `json:"severity"`
	Score       float64   `json:"score"`
}

// TSQuery parameters for time-series aggregation.
type TSQuery struct {
	ServiceName string    `json:"service_name"`
	Namespace   string    `json:"namespace"`
	From        time.Time `json:"from"`
	To          time.Time `json:"to"`
	IntervalMin int       `json:"interval_min"` // bucket size in minutes
}

// TSPoint is a single time-series bucket.
type TSPoint struct {
	Bucket time.Time `json:"bucket"`
	Count  uint64    `json:"count"`
}

// PackageStat is a package ranked by event volume.
type PackageStat struct {
	PackageName string `json:"package_name"`
	EventCount  uint64 `json:"event_count"`
}

// Client wraps a clickhouse-go/v2 connection.
type Client struct {
	conn driver.Conn
	log  *logrus.Entry
}

// NewClient opens a connection to ClickHouse. addr is a host:port string such
// as "localhost:9000".
func NewClient(addr string) (*Client, error) {
	return NewClientWithAuth(addr, "", "")
}

// NewClientWithAuth opens a connection with explicit credentials.
func NewClientWithAuth(addr, username, password string) (*Client, error) {
	conn, err := clickhouse.Open(&clickhouse.Options{
		Addr: []string{addr},
		Auth: clickhouse.Auth{
			Username: username,
			Password: password,
		},
		Settings: clickhouse.Settings{
			"max_execution_time": 60,
		},
	})
	if err != nil {
		return nil, fmt.Errorf("clickhouse open: %w", err)
	}
	if err := conn.Ping(context.Background()); err != nil {
		return nil, fmt.Errorf("clickhouse ping: %w", err)
	}
	return &Client{
		conn: conn,
		log:  logrus.WithField("component", "clickhouse"),
	}, nil
}

// CreateEventsTable idempotently creates the sentinel.events MergeTree table.
func (c *Client) CreateEventsTable() error {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	const ddl = `
		CREATE TABLE IF NOT EXISTS sentinel.events (
			event_id     String,
			timestamp    DateTime64(3),
			service_name LowCardinality(String),
			namespace    LowCardinality(String),
			package_name LowCardinality(String),
			dst_ip       IPv4,
			dst_port     UInt16,
			syscall_name LowCardinality(String),
			severity     LowCardinality(String),
			score        Float64
		) ENGINE = MergeTree()
		ORDER BY (timestamp, service_name, namespace, package_name)
		PARTITION BY toYYYYMMDD(timestamp)
	`
	return c.conn.Exec(ctx, ddl)
}

// InsertEvent inserts a single event using an async batch.
func (c *Client) InsertEvent(evt EventRow) error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	batch, err := c.conn.PrepareBatch(ctx, "INSERT INTO sentinel.events (event_id, timestamp, service_name, namespace, package_name, dst_ip, dst_port, syscall_name, severity, score)")
	if err != nil {
		return fmt.Errorf("prepare batch: %w", err)
	}
	if err := batch.Append(
		evt.EventID,
		evt.Timestamp,
		evt.ServiceName,
		evt.Namespace,
		evt.PackageName,
		evt.DstIP,
		evt.DstPort,
		evt.SyscallName,
		evt.Severity,
		evt.Score,
	); err != nil {
		return fmt.Errorf("batch append: %w", err)
	}
	if err := batch.Send(); err != nil {
		return fmt.Errorf("batch send: %w", err)
	}
	return nil
}

// QueryTimeSeries returns event counts grouped by a time bucket.
func (c *Client) QueryTimeSeries(query TSQuery) ([]TSPoint, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	interval := query.IntervalMin
	if interval <= 0 {
		interval = 5
	}

	q := `
		SELECT
			toStartOfInterval(timestamp, INTERVAL ? MINUTE) AS bucket,
			count() AS cnt
		FROM sentinel.events
		WHERE timestamp BETWEEN ? AND ?
	`
	args := []interface{}{interval, query.From, query.To}

	if query.ServiceName != "" {
		q += " AND service_name = ?"
		args = append(args, query.ServiceName)
	}
	if query.Namespace != "" {
		q += " AND namespace = ?"
		args = append(args, query.Namespace)
	}
	q += " GROUP BY bucket ORDER BY bucket"

	rows, err := c.conn.Query(ctx, q, args...)
	if err != nil {
		return nil, fmt.Errorf("query: %w", err)
	}
	defer rows.Close()

	var out []TSPoint
	for rows.Next() {
		var p TSPoint
		if err := rows.Scan(&p.Bucket, &p.Count); err != nil {
			return nil, fmt.Errorf("scan: %w", err)
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// QueryTopPackages returns the most frequently seen packages by event count.
func (c *Client) QueryTopPackages(limit int) ([]PackageStat, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	if limit <= 0 {
		limit = 10
	}

	rows, err := c.conn.Query(ctx,
		`SELECT package_name, count() AS cnt
		 FROM sentinel.events
		 GROUP BY package_name
		 ORDER BY cnt DESC
		 LIMIT ?`, limit)
	if err != nil {
		return nil, fmt.Errorf("query: %w", err)
	}
	defer rows.Close()

	var out []PackageStat
	for rows.Next() {
		var s PackageStat
		if err := rows.Scan(&s.PackageName, &s.EventCount); err != nil {
			return nil, fmt.Errorf("scan: %w", err)
		}
		out = append(out, s)
	}
	return out, rows.Err()
}
