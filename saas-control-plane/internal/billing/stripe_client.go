package billing

import (
	"errors"
	"fmt"
	"os"

	"github.com/stripe/stripe-go/v81"
	"github.com/stripe/stripe-go/v81/customer"
	"github.com/stripe/stripe-go/v81/invoice"
	"github.com/stripe/stripe-go/v81/subscription"
	"github.com/stripe/stripe-go/v81/webhook"
)

// StripeClient wraps the Stripe SDK and exposes Sentinel-specific helpers.
type StripeClient struct {
	secretKey     string
	webhookSecret string
}

// NewStripeClient creates a client from environment variables.
// If STRIPE_SECRET_KEY is empty the client operates in "dev" mode — every
// mutating method returns a stub object and a warning is logged.
func NewStripeClient() *StripeClient {
	return &StripeClient{
		secretKey:     os.Getenv("STRIPE_SECRET_KEY"),
		webhookSecret: os.Getenv("STRIPE_WEBHOOK_SECRET"),
	}
}

// IsConfigured returns true when a real Stripe secret key is present.
func (c *StripeClient) IsConfigured() bool {
	return c.secretKey != ""
}

// CreateCustomer creates a Stripe Customer mapped to a Sentinel tenant.
func (c *StripeClient) CreateCustomer(tenantID, email string) (*stripe.Customer, error) {
	if !c.IsConfigured() {
		return &stripe.Customer{
			ID:    "cus_dev_" + tenantID,
			Email: email,
		}, nil
	}
	stripe.Key = c.secretKey
	params := &stripe.CustomerParams{
		Email: stripe.String(email),
		Metadata: map[string]string{
			"tenant_id": tenantID,
		},
	}
	return customer.New(params)
}

// CreateSubscription creates a Stripe Subscription for a customer + price.
func (c *StripeClient) CreateSubscription(customerID, priceID string) (*stripe.Subscription, error) {
	if !c.IsConfigured() {
		return &stripe.Subscription{
			ID:       "sub_dev_" + priceID,
			Customer: &stripe.Customer{ID: customerID},
			Status:   stripe.SubscriptionStatusActive,
		}, nil
	}
	stripe.Key = c.secretKey
	params := &stripe.SubscriptionParams{
		Customer: stripe.String(customerID),
		Items: []*stripe.SubscriptionItemsParams{
			{Price: stripe.String(priceID)},
		},
	}
	return subscription.New(params)
}

// HandleWebhook verifies the Stripe-Signature header and returns the event.
func (c *StripeClient) HandleWebhook(payload []byte, sigHeader string) (*stripe.Event, error) {
	if c.webhookSecret == "" {
		return nil, errors.New("missing STRIPE_WEBHOOK_SECRET")
	}
	event, err := webhook.ConstructEvent(payload, sigHeader, c.webhookSecret)
	if err != nil {
		return nil, fmt.Errorf("webhook verification failed: %w", err)
	}
	return &event, nil
}

// GetInvoicePreview generates an upcoming invoice preview for a customer.
func (c *StripeClient) GetInvoicePreview(customerID string) (*stripe.Invoice, error) {
	if !c.IsConfigured() {
		return &stripe.Invoice{
			ID:       "in_dev_preview",
			Customer: &stripe.Customer{ID: customerID},
			AmountDue: 0,
		}, nil
	}
	stripe.Key = c.secretKey
	params := &stripe.InvoiceUpcomingParams{
		Customer: stripe.String(customerID),
	}
	return invoice.Upcoming(params)
}
