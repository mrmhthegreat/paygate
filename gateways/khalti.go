package gateways

import (
	"bytes"
	"context"
	"crypto/hmac"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/shopspring/decimal"

	"github.com/mrmhthegreat/paygate"
)

// ============================================================
// Khalti (Nepal)
// directly with "Authorization: Key <secret>" (no SDK).
// ============================================================

// KhaltiGateway implements paygate.PaymentGateway for Khalti.
type KhaltiGateway struct {
	secretKey string // live_secret_key / test_secret_key — sent as "Key <secret>"
	mode      string // "sandbox" or "live"
}

// NewKhalti constructs a KhaltiGateway from the merchant's stored settings.
//
// Settings keys:
//
//	secret_key  — Khalti secret key
func NewKhalti(settings map[string]string) paygate.PaymentGateway {
	g := &KhaltiGateway{mode: "live"}
	if settings != nil {
		g.secretKey = settings["secret_key"]
		if m := settings["mode"]; m != "" {
			g.mode = m
		}
	}
	return g
}

func (g *KhaltiGateway) Name() string { return "khalti" }

// Khalti API bases (sandbox: dev.khalti.com, live: khalti.com). Overridable
// for tests.
var (
	khaltiLiveAPIBase    = "https://khalti.com/api/v2"
	khaltiSandboxAPIBase = "https://dev.khalti.com/api/v2"
)

// khaltiBase returns the API base for the configured mode.
func (g *KhaltiGateway) khaltiBase() string {
	if g.mode == "sandbox" {
		return khaltiSandboxAPIBase
	}
	return khaltiLiveAPIBase
}

// khaltiCall performs one JSON REST call against the Khalti ePayment API
func (g *KhaltiGateway) khaltiCall(ctx context.Context, method, reqURL string, body any, out any) error {
	var reader io.Reader
	if body != nil {
		buf, err := json.Marshal(body)
		if err != nil {
			return fmt.Errorf("khalti: encode request: %w", err)
		}
		reader = bytes.NewReader(buf)
	}
	req, err := http.NewRequestWithContext(ctx, method, reqURL, reader)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Key "+g.secretKey)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	resp, err := doHTTP(req)
	if err != nil {
		return fmt.Errorf("khalti: http: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode >= 400 {
		var errOut struct {
			Detail string `json:"detail"`
		}
		_ = json.Unmarshal(respBody, &errOut)
		if errOut.Detail != "" {
			return fmt.Errorf("khalti: %s", errOut.Detail)
		}
		return fmt.Errorf("khalti: API returned %s: %s", resp.Status, truncate(string(respBody), 300))
	}
	if out != nil && len(respBody) > 0 {
		if err := json.Unmarshal(respBody, out); err != nil {
			return fmt.Errorf("khalti: decode response: %w", err)
		}
	}
	return nil
}

// khaltiPaisa converts rupees to paisa.
func khaltiPaisa(amount decimal.Decimal) int64 {
	return amount.Mul(decimal.NewFromInt(100)).Round(0).IntPart()
}

// khaltiSignOrder appends a signature over the order id and amount. The
// lookup API does not say which order a payment was for; only the unsigned
// return URL does. Without this, a customer could present a genuine small
// payment as payment for a larger order.
func (g *KhaltiGateway) khaltiSignOrder(orderID string, paisa int64) string {
	return orderID + "~" + callbackToken(g.secretKey, "khalti", orderID, strconv.FormatInt(paisa, 10))[:16]
}

// CreateCheckout initiates a Khalti ePayment and returns payment_url.
// POST {base}/epayment/initiate/
// with {return_url, website_url, amount (paisa), purchase_order_id,
// pidx as orders.txn_id and redirects to payment_url.
func (g *KhaltiGateway) CreateCheckout(ctx context.Context, order paygate.Order) (string, error) {
	if g.secretKey == "" {
		return "", fmt.Errorf("khalti: secret_key required")
	}
	if order.Amount.LessThanOrEqual(decimal.Zero) {
		return "", fmt.Errorf("khalti: amount must be positive")
	}
	if order.Currency != "" && !strings.EqualFold(order.Currency, "NPR") {
		// KhaltiPaymentService only supports NPR.
		return "", fmt.Errorf("khalti: does not support %s currency. Supported currencies: NPR", order.Currency)
	}
	if order.RedirectURL == "" {
		return "", fmt.Errorf("khalti: return_url required")
	}

	purchaseOrderName := order.Description
	if purchaseOrderName == "" {
		purchaseOrderName = "Order #" + order.OrderID
	}

	body := map[string]any{
		"return_url":          order.RedirectURL,
		"website_url":         order.RedirectURL,
		"amount":              khaltiPaisa(order.Amount),
		"purchase_order_id":   g.khaltiSignOrder(order.OrderID, khaltiPaisa(order.Amount)),
		"purchase_order_name": purchaseOrderName,
	}

	var out struct {
		Pidx       string `json:"pidx"`
		PaymentURL string `json:"payment_url"`
		Detail     string `json:"detail"`
	}
	if err := g.khaltiCall(ctx, http.MethodPost, g.khaltiBase()+"/epayment/initiate/", body, &out); err != nil {
		return "", err
	}
	if out.PaymentURL == "" {
		return "", fmt.Errorf("khalti: payment_url missing in initiate response")
	}
	return out.PaymentURL, nil
}

// HandleWebhook handles the return redirect, which carries pidx and
// purchase_order_id as query parameters. The payment is confirmed through the
// lookup API and must match the signed order id and amount.
//
// Khalti has no server-to-server webhook: route the return URL here, and use
// the same transaction id only once.
func (g *KhaltiGateway) HandleWebhook(ctx context.Context, payload []byte, headers http.Header) (paygate.OrderResult, error) {
	if g.secretKey == "" {
		return paygate.OrderResult{}, fmt.Errorf("khalti: secret_key required")
	}
	var callback struct {
		Pidx            string `json:"pidx"`
		PurchaseOrderID string `json:"purchase_order_id"`
	}
	if json.Unmarshal(payload, &callback) != nil {
		vals, err := url.ParseQuery(string(payload))
		if err != nil {
			return paygate.OrderResult{}, fmt.Errorf("khalti: invalid callback payload: %w", err)
		}
		callback.Pidx = vals.Get("pidx")
		callback.PurchaseOrderID = vals.Get("purchase_order_id")
	}
	if callback.Pidx == "" {
		return paygate.OrderResult{}, fmt.Errorf("khalti: pidx missing in callback payload")
	}

	var out struct {
		Status        string `json:"status"`
		TransactionID string `json:"transaction_id"`
		TotalAmount   int64  `json:"total_amount"`
	}
	if err := g.khaltiCall(ctx, http.MethodPost, g.khaltiBase()+"/epayment/lookup/",
		map[string]any{"pidx": callback.Pidx}, &out); err != nil {
		return paygate.OrderResult{}, err
	}

	signed := callback.PurchaseOrderID
	i := strings.LastIndex(signed, "~")
	if i < 0 || !hmac.Equal([]byte(signed), []byte(g.khaltiSignOrder(signed[:i], out.TotalAmount))) {
		return paygate.OrderResult{}, fmt.Errorf("khalti: payment does not belong to this order")
	}

	status := paygate.StatusFailed // "User canceled", "Expired"
	switch strings.ToLower(out.Status) {
	case "completed":
		status = paygate.StatusSucceeded
	case "refunded", "partially refunded":
		status = paygate.StatusRefunded
	case "pending", "initiated", "unknown":
		status = paygate.StatusPending
	}
	return paygate.OrderResult{
		OrderID:       signed[:i],
		PaymentStatus: status,
		TransactionID: firstNonEmpty(out.TransactionID, callback.Pidx),
		RawResponse:   payload,
	}, nil
}

// Refund issues a refund: POST /api/merchant-transaction/{transaction_id}/refund/.
// A zero amount, or the full order amount, refunds everything. Khalti also
// wants the customer's phone number (order.CustomerPhone) for a partial
// refund.
func (g *KhaltiGateway) Refund(ctx context.Context, order paygate.Order, amount decimal.Decimal) error {
	if g.secretKey == "" {
		return fmt.Errorf("khalti: secret_key required")
	}
	if order.TransactionID == "" {
		return fmt.Errorf("khalti: no transaction id known for order %s", order.OrderID)
	}
	body := map[string]any{}
	if amount.GreaterThan(decimal.Zero) && !amount.Equal(order.Amount) {
		if order.CustomerPhone == "" {
			return fmt.Errorf("khalti: customer phone required for a partial refund")
		}
		body["amount"] = khaltiPaisa(amount)
		body["mobile"] = order.CustomerPhone
	}
	// The refund API is not versioned.
	base := strings.TrimSuffix(g.khaltiBase(), "/v2")
	return g.khaltiCall(ctx, http.MethodPost,
		base+"/merchant-transaction/"+url.PathEscape(order.TransactionID)+"/refund/", body, nil)
}

func init() {
	paygate.DefaultRegistry().Register(NewKhalti(nil))
	paygate.RegisterFactory("khalti", NewKhalti)
}
