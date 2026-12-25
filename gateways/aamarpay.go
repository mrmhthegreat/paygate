package gateways

import (
	"context"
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
// Aamarpay (Bangladesh)
// HTTP client only — no vendor SDK.
// ============================================================

// AamarpayGateway implements paygate.PaymentGateway for Aamarpay.
type AamarpayGateway struct {
	storeID      string
	signatureKey string
	mode         string // "sandbox" or "live"
}

// NewAamarpay constructs an AamarpayGateway from the merchant's stored settings.
//
// Settings keys:
//
//	store_id      — Aamarpay store ID
//	signature_key — Aamarpay signature key
//
//	mode          — "sandbox" or "live"
func NewAamarpay(settings map[string]string) paygate.PaymentGateway {
	g := &AamarpayGateway{mode: "sandbox"}
	if settings != nil {
		g.storeID = settings["store_id"]
		g.signatureKey = settings["signature_key"]
		if m := settings["mode"]; m != "" {
			g.mode = m
		}
	}
	return g
}

func (g *AamarpayGateway) Name() string { return "aamarpay" }

// aamarpaySandboxHost / aamarpayLiveHost are the API+redirect hosts per mode,
// overridable for tests.
var (
	aamarpaySandboxHost = "https://sandbox.aamarpay.com"
	aamarpayLiveHost    = "https://secure.aamarpay.com"
)

// aamarpayHost returns the gateway host for the configured mode.
func (g *AamarpayGateway) aamarpayHost() string {
	if g.mode == "live" {
		return aamarpayLiveHost
	}
	return aamarpaySandboxHost
}

// CreateCheckout registers the payment and returns the URL of its hosted page.
// aamarPay sends the customer's browser to the webhook URL with a POST.
func (g *AamarpayGateway) CreateCheckout(ctx context.Context, order paygate.Order) (string, error) {
	if g.storeID == "" || g.signatureKey == "" {
		return "", fmt.Errorf("aamarpay: store_id and signature_key required")
	}
	if order.Amount.LessThanOrEqual(decimal.Zero) {
		return "", fmt.Errorf("aamarpay: amount must be positive")
	}
	host := g.aamarpayHost()
	callback := firstNonEmpty(order.WebhookURL, order.RedirectURL)

	form := url.Values{}
	form.Set("store_id", g.storeID)
	form.Set("amount", order.Amount.StringFixed(2))
	form.Set("payment_type", "")
	form.Set("currency", order.Currency)
	form.Set("tran_id", order.OrderID)
	form.Set("cus_name", order.CustomerName)
	form.Set("cus_email", order.CustomerEmail)
	form.Set("cus_add1", "")
	form.Set("cus_add2", "")
	form.Set("cus_city", "")
	form.Set("cus_state", "")
	form.Set("cus_postcode", "")
	form.Set("cus_country", "")
	form.Set("cus_phone", firstNonEmpty(order.CustomerPhone, "1234567890"))
	form.Set("success_url", callback)
	form.Set("fail_url", callback)
	form.Set("cancel_url", callback)
	form.Set("signature_key", g.signatureKey)
	form.Set("desc", order.Description)

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, host+"/request.php", strings.NewReader(form.Encode()))
	if err != nil {
		return "", fmt.Errorf("aamarpay: %w", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := doHTTP(req)
	if err != nil {
		return "", fmt.Errorf("aamarpay: http: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode >= 400 {
		return "", fmt.Errorf("aamarpay: API returned %s: %s", resp.Status, truncate(string(body), 300))
	}

	// The reply is a JSON-quoted path such as "\/paynow.php?track=AAM123".
	path := strings.TrimSpace(string(body))
	path = strings.ReplaceAll(path, "\\", "")
	path = strings.ReplaceAll(path, "\"", "")
	path = strings.Trim(strings.TrimSpace(path), "/")
	if !strings.Contains(path, "track=") {
		return "", fmt.Errorf("aamarpay: request refused: %s", truncate(path, 300))
	}
	return host + "/" + path, nil
}

// HandleWebhook takes only the order id from the callback. The callback is
// not signed, so the outcome comes from aamarPay's transaction check API:
//
//	GET /api/v1/trxcheck/request.php?request_id={order id}&type=json
func (g *AamarpayGateway) HandleWebhook(ctx context.Context, payload []byte, headers http.Header) (paygate.OrderResult, error) {
	if g.storeID == "" || g.signatureKey == "" {
		return paygate.OrderResult{}, fmt.Errorf("aamarpay: store_id and signature_key required")
	}
	form, err := url.ParseQuery(string(payload))
	if err != nil {
		return paygate.OrderResult{}, fmt.Errorf("aamarpay: invalid callback payload: %w", err)
	}
	orderID := form.Get("mer_txnid")
	if orderID == "" {
		return paygate.OrderResult{}, fmt.Errorf("aamarpay: missing mer_txnid in callback")
	}

	query := url.Values{
		"request_id": {orderID}, "store_id": {g.storeID},
		"signature_key": {g.signatureKey}, "type": {"json"},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet,
		g.aamarpayHost()+"/api/v1/trxcheck/request.php?"+query.Encode(), nil)
	if err != nil {
		return paygate.OrderResult{}, fmt.Errorf("aamarpay: %w", err)
	}
	resp, err := doHTTP(req)
	if err != nil {
		return paygate.OrderResult{}, fmt.Errorf("aamarpay: http: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode >= 400 {
		return paygate.OrderResult{}, fmt.Errorf("aamarpay: API returned %s: %s", resp.Status, truncate(string(body), 300))
	}
	var check struct {
		TxnID     flexString `json:"pg_txnid"`
		OrderID   flexString `json:"mer_txnid"`
		PayStatus string     `json:"pay_status"`
	}
	if err := json.Unmarshal(body, &check); err != nil {
		return paygate.OrderResult{}, fmt.Errorf("aamarpay: decode response: %w", err)
	}
	if string(check.OrderID) != orderID {
		return paygate.OrderResult{}, fmt.Errorf("aamarpay: transaction %s not found", truncate(orderID, 50))
	}

	status := paygate.StatusPending
	switch strings.ToLower(check.PayStatus) {
	case "successful":
		status = paygate.StatusSucceeded
	case "failed", "canceled", "cancelled", "expired":
		status = paygate.StatusFailed
	}
	return paygate.OrderResult{
		OrderID:       orderID,
		PaymentStatus: status,
		TransactionID: firstNonEmpty(string(check.TxnID), orderID),
		RawResponse:   payload,
	}, nil
}

// Refund — Aamarpay exposes no refund API; refunds are
// processed manually from the merchant dashboard.
func (g *AamarpayGateway) Refund(ctx context.Context, order paygate.Order, amount decimal.Decimal) error {
	return refundUnsupported("aamarpay")
}

func init() {
	paygate.DefaultRegistry().Register(NewAamarpay(nil))
	paygate.RegisterFactory("aamarpay", NewAamarpay)
}
