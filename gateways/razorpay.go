package gateways

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/shopspring/decimal"

	"github.com/paygate-go/paygate"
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
//	enabled         — "1" / "0"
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

// razorpayCall performs one basic-auth REST call against the Razorpay API.
func (g *RazorpayGateway) razorpayCall(ctx context.Context, method, path string, form url.Values, out any) error {
	var body io.Reader
	reqURL := razorpayAPIBase + path
	if form != nil {
		if method == http.MethodGet {
			reqURL += "?" + form.Encode()
		} else {
			body = strings.NewReader(form.Encode())
		}
	}
	req, err := http.NewRequestWithContext(ctx, method, reqURL, body)
	if err != nil {
		return err
	}
	req.SetBasicAuth(g.keyID, g.keySecret)
	if form != nil && method != http.MethodGet {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	resp, err := sharedHTTPClient.Do(req)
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

// CreateCheckout creates a Razorpay Order and returns the hosted-checkout
// URL for the checkout.js flow:
//
//	POST /v1/orders {amount: paise, currency, receipt: order_id, notes}
//	→ https://checkout.razorpay.com/v1/checkout.js flow with the returned
//	  order id and the key id.
func (g *RazorpayGateway) CreateCheckout(ctx context.Context, order paygate.Order) (string, error) {
	if g.keyID == "" || g.keySecret == "" {
		return "", fmt.Errorf("razorpay: key_id and key_secret required")
	}
	if order.Amount.LessThanOrEqual(decimal.Zero) {
		return "", fmt.Errorf("razorpay: amount must be positive")
	}
	paise := order.Amount.Mul(decimal.NewFromInt(100))
	f, _ := paise.Float64()

	form := url.Values{}
	form.Set("amount", strconv.FormatInt(int64(f+0.5), 10))
	form.Set("currency", order.Currency)
	form.Set("receipt", order.OrderID)
	form.Set("notes[order_id]", order.OrderID)
	if order.CustomerEmail != "" {
		form.Set("notes[email]", order.CustomerEmail)
	}

	var out struct {
		ID     string `json:"id"`
		Amount int64  `json:"amount"`
		Status string `json:"status"`
		Error  *struct {
			Description string `json:"description"`
		} `json:"error"`
	}
	if err := g.razorpayCall(ctx, http.MethodPost, "/orders", form, &out); err != nil {
		return "", err
	}
	if out.Error != nil {
		return "", fmt.Errorf("razorpay: %s", out.Error.Description)
	}
	if out.ID == "" {
		return "", fmt.Errorf("razorpay: order id missing in response")
	}
	return "https://checkout.razorpay.com/v1/checkout.js?order_id=" + url.QueryEscape(out.ID) +
		"&key_id=" + url.QueryEscape(g.keyID), nil
}

// razorpayWebhook is the webhook payload subset we read.
type razorpayWebhook struct {
	Event   string          `json:"event"`
	Payload json.RawMessage `json:"payload"`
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

	// payload.paygate.entity.{id, order_id, status, notes}
	var paymentEntity struct {
		Payment struct {
			Entity struct {
				ID      string `json:"id"`
				OrderID string `json:"order_id"`
				Status  string `json:"status"`
				Notes   struct {
					OrderID string `json:"order_id"`
				} `json:"notes"`
			} `json:"entity"`
		} `json:"payment"`
	}
	_ = json.Unmarshal(event.Payload, &paymentEntity)
	entity := paymentEntity.Payment.Entity

	status := paygate.StatusPending
	switch {
	case event.Event == "paygate.captured", entity.Status == "captured":
		status = paygate.StatusSucceeded
	case event.Event == "paygate.failed", entity.Status == "failed":
		status = paygate.StatusFailed
	case event.Event == "refund.processed", strings.HasPrefix(event.Event, "refund."):
		status = paygate.StatusRefunded
	}

	orderID := entity.Notes.OrderID
	if orderID == "" {
		orderID = entity.OrderID
	}
	// The order_id is Razorpay's order_NNN id; map it back to our receipt
	// (our order id) via the API when we only have the Razorpay reference.
	if orderID != "" && strings.HasPrefix(orderID, "order_") {
		if receipt := g.receiptForOrder(ctx, orderID); receipt != "" {
			orderID = receipt
		}
	}

	return paygate.OrderResult{
		OrderID:       orderID,
		PaymentStatus: status,
		TransactionID: entity.ID,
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

// Refund issues a Razorpay refund via the Refunds API:
func (g *RazorpayGateway) Refund(ctx context.Context, order paygate.Order, amount decimal.Decimal) error {
	if g.keyID == "" || g.keySecret == "" {
		return fmt.Errorf("razorpay: key_id and key_secret required")
	}
	paymentID := order.TransactionID
	if paymentID == "" {
		// Resolve the payment from the Razorpay order.
		var out struct {
			Items []struct {
				ID      string `json:"id"`
				Status  string `json:"status"`
				OrderID string `json:"order_id"`
			} `json:"items"`
		}
		if err := g.razorpayCall(ctx, http.MethodGet, "/payments", nil, &out); err != nil {
			return err
		}
		for _, p := range out.Items {
			if p.OrderID == order.OrderID || strings.HasSuffix(order.OrderID, p.ID) {
				paymentID = p.ID
				break
			}
		}
	}
	if paymentID == "" {
		return fmt.Errorf("razorpay: no payment id known for order %s", order.OrderID)
	}

	form := url.Values{}
	if amount.GreaterThan(decimal.Zero) {
		paise := amount.Mul(decimal.NewFromInt(100))
		f, _ := paise.Float64()
		form.Set("amount", strconv.FormatInt(int64(f+0.5), 10))
	}
	var out struct {
		ID     string `json:"id"`
		Status string `json:"status"`
		Error  *struct {
			Description string `json:"description"`
		} `json:"error"`
	}
	if err := g.razorpayCall(ctx, http.MethodPost,
		"/payments/"+url.PathEscape(paymentID)+"/refund", form, &out); err != nil {
		return err
	}
	if out.Error != nil {
		return fmt.Errorf("razorpay: refund failed: %s", out.Error.Description)
	}
	return nil
}

func init() {
	paygate.DefaultRegistry().Register(NewRazorpay(nil))
	paygate.RegisterFactory("razorpay", NewRazorpay)
}

// nowFunc is overridable for tests (used by the PayPal token cache).
var nowFunc = time.Now
