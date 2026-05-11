package billing

import (
	"context"
	"fmt"
	"time"

	"github.com/sirupsen/logrus"
)

// Stub is a no-op billing implementation. It logs usage events so that
// a future Stripe integration can replay or aggregate them.
type Stub struct {
	log *logrus.Entry
}

// NewStub creates a billing stub.
func NewStub() *Stub {
	return &Stub{log: logrus.WithField("component", "billing-stub")}
}

// UsageEvent represents a billable action.
type UsageEvent struct {
	TenantID  string    `json:"tenant_id"`
	EventType string    `json:"event_type"` // e.g. "alert", "forensics_llm_call"
	Quantity  int       `json:"quantity"`
	TS        time.Time `json:"ts"`
}

// Record logs the usage event. In production this would write to Stripe
// UsageRecords or a durable outbound queue.
func (s *Stub) Record(ctx context.Context, ev UsageEvent) error {
	s.log.WithFields(logrus.Fields{
		"tenant_id":  ev.TenantID,
		"event_type": ev.EventType,
		"quantity":   ev.Quantity,
		"ts":         ev.TS.Format(time.RFC3339),
	}).Info("billing event recorded (stub)")
	return nil
}

// GetPlan returns the plan for a tenant. Stub always returns "free".
func (s *Stub) GetPlan(ctx context.Context, tenantID string) (string, error) {
	return "free", nil
}

// CheckLimit returns true if the tenant is within their quota.
// Stub always allows.
func (s *Stub) CheckLimit(ctx context.Context, tenantID string, eventType string, quantity int) (bool, error) {
	return true, nil
}

// Invoice generates an invoice for a tenant. Stub returns a placeholder.
func (s *Stub) Invoice(ctx context.Context, tenantID string, periodStart, periodEnd time.Time) (string, error) {
	return fmt.Sprintf("stub-invoice-%s-%s", tenantID, periodStart.Format("20060102")), nil
}
