package billing

import (
	"encoding/json"
	"io"
	"net/http"
	"os"

	"github.com/gorilla/mux"
	"github.com/sirupsen/logrus"
)

// PriceIDs maps Sentinel plan names to Stripe Price IDs.
// Override via STRIPE_PRICE_EDGE, STRIPE_PRICE_PLATFORM env vars.
var PriceIDs = map[string]string{
	"edge":     getEnv("STRIPE_PRICE_EDGE", "price_edge_placeholder"),
	"platform": getEnv("STRIPE_PRICE_PLATFORM", "price_platform_placeholder"),
	"sovereign": getEnv("STRIPE_PRICE_SOVEREIGN", "price_sovereign_placeholder"),
}

// RegisterRoutes wires billing REST handlers onto the provided router.
func RegisterRoutes(r *mux.Router, client *StripeClient) {
	h := &handler{client: client}
	r.HandleFunc("/subscribe", h.subscribe).Methods("POST")
	r.HandleFunc("/webhook", h.webhook).Methods("POST")
	r.HandleFunc("/invoice", h.invoicePreview).Methods("GET")
}

type handler struct {
	client *StripeClient
}

func (h *handler) subscribe(w http.ResponseWriter, r *http.Request) {
	var req struct {
		TenantID string `json:"tenant_id"`
		Email    string `json:"email"`
		Plan     string `json:"plan"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	if req.TenantID == "" || req.Email == "" || req.Plan == "" {
		writeErr(w, http.StatusBadRequest, "missing_fields", "tenant_id, email and plan are required")
		return
	}

	priceID, ok := PriceIDs[req.Plan]
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid_plan", "unknown plan: "+req.Plan)
		return
	}

	customer, err := h.client.CreateCustomer(req.TenantID, req.Email)
	if err != nil {
		logrus.WithError(err).Error("failed to create stripe customer")
		writeErr(w, http.StatusInternalServerError, "stripe_error", err.Error())
		return
	}

	sub, err := h.client.CreateSubscription(customer.ID, priceID)
	if err != nil {
		logrus.WithError(err).Error("failed to create stripe subscription")
		writeErr(w, http.StatusInternalServerError, "stripe_error", err.Error())
		return
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]interface{}{
		"customer_id":     customer.ID,
		"subscription_id": sub.ID,
		"status":          sub.Status,
		"plan":            req.Plan,
	})
}

func (h *handler) webhook(w http.ResponseWriter, r *http.Request) {
	payload, err := io.ReadAll(r.Body)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "read_error", err.Error())
		return
	}
	sigHeader := r.Header.Get("Stripe-Signature")
	if sigHeader == "" {
		writeErr(w, http.StatusBadRequest, "missing_signature", "Stripe-Signature header required")
		return
	}

	event, err := h.client.HandleWebhook(payload, sigHeader)
	if err != nil {
		logrus.WithError(err).Warn("stripe webhook verification failed")
		writeErr(w, http.StatusBadRequest, "verification_failed", err.Error())
		return
	}

	logrus.WithFields(logrus.Fields{
		"type":   event.Type,
		"id":     event.ID,
		"stripe": true,
	}).Info("stripe webhook received")

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]interface{}{
		"received": true,
		"type":     event.Type,
	})
}

func (h *handler) invoicePreview(w http.ResponseWriter, r *http.Request) {
	customerID := r.URL.Query().Get("customer_id")
	if customerID == "" {
		writeErr(w, http.StatusBadRequest, "missing_customer_id", "customer_id query param required")
		return
	}

	inv, err := h.client.GetInvoicePreview(customerID)
	if err != nil {
		logrus.WithError(err).Error("failed to preview invoice")
		writeErr(w, http.StatusInternalServerError, "stripe_error", err.Error())
		return
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]interface{}{
		"invoice_id": inv.ID,
		"amount_due": inv.AmountDue,
		"currency":   inv.Currency,
	})
}

func writeErr(w http.ResponseWriter, status int, code, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]interface{}{
		"error": map[string]string{"code": code, "message": msg},
	})
}

func getEnv(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

var _ = getEnv // silence unused warning if no other caller exists
