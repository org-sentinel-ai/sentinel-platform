package forensics_client

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"sync"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/sirupsen/logrus"
)

// AlertEnvelope is the payload we POST to the forensics service. Every field
// here crosses the privacy boundary and must pass through the anonymizer
// (forensics/app/anonymizer.py) before any Claude or Gemini call.
type AlertEnvelope struct {
	AlertID        string                 `json:"alert_id"`
	Severity       string                 `json:"severity"`
	ServiceName    string                 `json:"service_name"`
	Namespace      string                 `json:"namespace"`
	PackageName    string                 `json:"package_name"`
	PackageVersion string                 `json:"package_version"`
	DstIP          string                 `json:"dst_ip"`
	DstPort        int32                  `json:"dst_port"`
	SyscallName    string                 `json:"syscall_name"`
	Drift          bool                   `json:"drift"`
	Extra          map[string]interface{} `json:"extra,omitempty"`
}

// PostMortem is the structured-output document the forensics LLM returns.
type Result struct {
	PostMortem   string          `json:"post_mortem_md"`
	SafePinPatch json.RawMessage `json:"safe_pin_patch"`
	SlackCard    json.RawMessage `json:"slack_card"`
}

// Client owns a bounded queue and a worker pool.
type Client struct {
	baseURL string
	http    *http.Client
	pool    *pgxpool.Pool
	log     *logrus.Entry

	queue   chan AlertEnvelope
	workers int

	closeOnce sync.Once
	closed    chan struct{}
}

// NewClient constructs a Client. baseURL like "http://forensics:8082".
// queueDepth=0 falls back to 1024, workers=0 falls back to 4.
func NewClient(baseURL string, pool *pgxpool.Pool, queueDepth, workers int) *Client {
	if queueDepth <= 0 {
		queueDepth = 1024
	}
	if workers <= 0 {
		workers = 4
	}
	return &Client{
		baseURL: baseURL,
		http:    &http.Client{Timeout: 30 * time.Second},
		pool:    pool,
		log:     logrus.WithField("component", "forensics"),
		queue:   make(chan AlertEnvelope, queueDepth),
		workers: workers,
		closed:  make(chan struct{}),
	}
}

// Start spins up the worker pool.
func (c *Client) Start(ctx context.Context) {
	for i := 0; i < c.workers; i++ {
		go c.worker(ctx)
	}
}

// Stop closes the queue and waits for workers (best effort, capped by ctx).
func (c *Client) Stop() {
	c.closeOnce.Do(func() {
		close(c.queue)
	})
}

// Enqueue is non-blocking. If the queue is full, the envelope is dropped and
// a warning is logged. Returns true on accept.
func (c *Client) Enqueue(env AlertEnvelope) bool {
	if c.baseURL == "" {
		// Forensics not configured — silently no-op.
		return false
	}
	select {
	case c.queue <- env:
		return true
	default:
		c.log.WithField("alert_id", env.AlertID).Warn("forensics queue full, dropping")
		return false
	}
}

func (c *Client) worker(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case env, ok := <-c.queue:
			if !ok {
				return
			}
			if err := c.process(ctx, env); err != nil {
				c.log.WithError(err).WithField("alert_id", env.AlertID).Warn("forensics enrichment failed")
			}
		}
	}
}

func (c *Client) process(ctx context.Context, env AlertEnvelope) error {
	body, err := json.Marshal(env)
	if err != nil {
		return fmt.Errorf("marshal: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+"/v1/incidents", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("post: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("forensics returned %s", resp.Status)
	}
	var out Result
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return fmt.Errorf("decode: %w", err)
	}
	return c.persist(ctx, env.AlertID, out)
}

func (c *Client) persist(ctx context.Context, alertID string, r Result) error {
	const sqlText = `
		UPDATE alerts
		SET post_mortem_md = $1,
		    safe_pin_patch = $2,
		    slack_card = $3
		WHERE alert_id = $4
	`
	_, err := c.pool.Exec(ctx, sqlText, r.PostMortem, r.SafePinPatch, r.SlackCard, alertID)
	if err != nil {
		return fmt.Errorf("persist forensics: %w", err)
	}
	return nil
}
