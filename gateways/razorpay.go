package gateways

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"

	"github.com/shopspring/decimal"

	"github.com/mrmhthegreat/paygate"
)

// ============================================================
// Razorpay
// direct REST calls (basic auth) + X-Razorpay-Signature verify.
// ============================================================

// RazorpayGateway implements paygate.PaymentGateway for Razorpay.
type RazorpayGateway struct {
	keyID         string // rzp_live_... / rzp_test_...
	keySecret     string // paired secret
	webhookSecret string // signs the X-Razorpay-Signature header
}

// NewRazorpay constructs a RazorpayGateway from the merchant's stored settings.
//
// Settings keys:
//
//	key_id          — Razorpay key ID
//	key_secret      — Razorpay key secret
//	webhook_secret  — Razorpay webhook secret
func NewRazorpay(settings map[string]string) paygate.PaymentGateway {
	g := &RazorpayGateway{}
	if settings != nil {
		g.keyID = settings["key_id"]
		g.keySecret = settings["key_secret"]
		g.webhookSecret = settings["webhook_secret"]
	}
	return g
}

func (g *RazorpayGateway) Name() string { return "razorpay" }

// razorpayAPIBase is overridable for tests.
var razorpayAPIBase = "https://api.razorpay.com/v1"

// razorpayCall performs one basic-auth JSON call against the Razorpay API.
func (g *RazorpayGateway) razorpayCall(ctx context.Context, method, path string, in, out any) error {
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return fmt.Errorf("razorpay: encode request: %w", err)
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, razorpayAPIBase+path, body)
	if err != nil {
		return err
	}
	req.SetBasicAuth(g.keyID, g.keySecret)
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := doHTTP(req)
	if err != nil {
		return fmt.Errorf("razorpay: http: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode >= 400 {
		return fmt.Errorf("razorpay: API returned %s: %s", resp.Status, truncate(string(respBody), 300))
	}
	if out != nil && len(respBody) > 0 {
		if err := json.Unmarshal(respBody, out); err != nil {
			return fmt.Errorf("razorpay: decode response: %w", err)
		}
	}
	return nil
}

// CreateCheckout creates a Payment Link and returns its hosted page:
//
//	POST /v1/payment_links {amount, currency, reference_id, customer, ...}
//	→ short_url
//
// Razorpay's other checkout is a JavaScript widget, which has no URL to
// redirect to. Reference ids must be unique and at most 40 characters.
func (g *RazorpayGateway) CreateCheckout(ctx context.Context, order paygate.Order) (string, error) {
	if g.keyID == "" || g.keySecret == "" {
		return "", fmt.Errorf("razorpay: key_id and key_secret required")
	}
	if order.Amount.LessThanOrEqual(decimal.Zero) {
		return "", fmt.Errorf("razorpay: amount must be positive")
	}
	if len(order.OrderID) > 40 {
		return "", fmt.Errorf("razorpay: order id longer than 40 characters")
	}
	currency := strings.ToUpper(firstNonEmpty(order.Currency, "INR"))
	payload := map[string]any{
		"amount":       paygate.MinorUnits(order.Amount, currency),
		"currency":     currency,
		"reference_id": order.OrderID,
		"description":  firstNonEmpty(order.Description, "Order "+order.OrderID),
		"notes":        map[string]string{"order_id": order.OrderID},
	}
	customer := map[string]string{}
	for k, v := range map[string]string{
		"name": order.CustomerName, "email": order.CustomerEmail, "contact": order.CustomerPhone,
	} {
		if v != "" {
			customer[k] = v
		}
	}
	if len(customer) > 0 {
		payload["customer"] = customer
	}
	if order.RedirectURL != "" {
		payload["callback_url"] = order.RedirectURL
		payload["callback_method"] = "get"
	}

	var out struct {
		ShortURL string `json:"short_url"`
	}
	if err := g.razorpayCall(ctx, http.MethodPost, "/payment_links", payload, &out); err != nil {
		return "", err
	}
	if out.ShortURL == "" {
		return "", fmt.Errorf("razorpay: short_url missing in response")
	}
	return out.ShortURL, nil
}

// razorpayWebhook is the webhook payload subset we read.
type razorpayWebhook struct {
	Event   string `json:"event"`
	Payload struct {
		PaymentLink struct {
			Entity struct {
				ReferenceID string `json:"reference_id"`
			} `json:"entity"`
		} `json:"payment_link"`
		Payment struct {
			Entity struct {
				ID      string  `json:"id"`
				OrderID string  `json:"order_id"`
				Notes   flexMap `json:"notes"`
			} `json:"entity"`
		} `json:"payment"`
		Order struct {
			Entity struct {
				Receipt string `json:"receipt"`
			} `json:"entity"`
		} `json:"order"`
	} `json:"payload"`
}

// HandleWebhook verifies the X-Razorpay-Signature header (HMAC-SHA256 over
// the raw body with the webhook secret) and normalizes the payment event.
func (g *RazorpayGateway) HandleWebhook(ctx context.Context, payload []byte, headers http.Header) (paygate.OrderResult, error) {
	sig := headers.Get("X-Razorpay-Signature")
	if sig == "" {
		return paygate.OrderResult{}, fmt.Errorf("razorpay: missing X-Razorpay-Signature header")
	}
	if g.webhookSecret == "" {
		return paygate.OrderResult{}, fmt.Errorf("razorpay: webhook_secret not configured")
	}
	mac := hmac.New(sha256.New, []byte(g.webhookSecret))
	mac.Write(payload)
	expected := hex.EncodeToString(mac.Sum(nil))
	if !hmac.Equal([]byte(expected), []byte(sig)) {
		return paygate.OrderResult{}, fmt.Errorf("razorpay: webhook signature mismatch")
	}

	var event razorpayWebhook
	if err := json.Unmarshal(payload, &event); err != nil {
		return paygate.OrderResult{}, fmt.Errorf("razorpay: invalid webhook payload: %w", err)
	}

	status := paygate.StatusPending
	switch event.Event {
	case "payment_link.paid", "payment.captured", "order.paid":
		status = paygate.StatusSucceeded
	case "payment.failed", "payment_link.cancelled", "payment_link.expired":
		status = paygate.StatusFailed
	case "refund.processed":
		status = paygate.StatusRefunded
	}

	p := event.Payload
	orderID := firstNonEmpty(p.PaymentLink.Entity.ReferenceID,
		p.Payment.Entity.Notes["order_id"], p.Order.Entity.Receipt)
	if orderID == "" && p.Payment.Entity.OrderID != "" {
		orderID = g.receiptForOrder(ctx, p.Payment.Entity.OrderID)
	}
	if orderID == "" {
		return paygate.OrderResult{}, fmt.Errorf("razorpay: %s has no order id: %w", event.Event, paygate.ErrIgnored)
	}

	return paygate.OrderResult{
		OrderID:       orderID,
		PaymentStatus: status,
		TransactionID: p.Payment.Entity.ID,
		RawResponse:   payload,
	}, nil
}

// receiptForOrder resolves our order id (receipt) from a Razorpay order id.
func (g *RazorpayGateway) receiptForOrder(ctx context.Context, razorpayOrderID string) string {
	var out struct {
		Receipt string `json:"receipt"`
	}
	if err := g.razorpayCall(ctx, http.MethodGet, "/orders/"+url.PathEscape(razorpayOrderID), nil, &out); err != nil {
		return ""
	}
	return out.Receipt
}

// Refund issues a refund: POST /v1/payments/{id}/refund. A zero amount
// refunds everything. order.TransactionID must be the pay_ id from the
// webhook result.
func (g *RazorpayGateway) Refund(ctx context.Context, order paygate.Order, amount decimal.Decimal) error {
	if g.keyID == "" || g.keySecret == "" {
		return fmt.Errorf("razorpay: key_id and key_secret required")
	}
	if order.TransactionID == "" {
		return fmt.Errorf("razorpay: no payment id known for order %s", order.OrderID)
	}
	body := map[string]any{}
	if amount.GreaterThan(decimal.Zero) {
		body["amount"] = paygate.MinorUnits(amount, firstNonEmpty(order.Currency, "INR"))
	}
	var out struct {
		Status string `json:"status"`
	}
	if err := g.razorpayCall(ctx, http.MethodPost,
		"/payments/"+url.PathEscape(order.TransactionID)+"/refund", body, &out); err != nil {
		return err
	}
	if out.Status == "failed" {
		return fmt.Errorf("razorpay: refund failed")
	}
	return nil
}

func init() {
	paygate.DefaultRegistry().Register(NewRazorpay(nil))
	paygate.RegisterFactory("razorpay", NewRazorpay)
}
