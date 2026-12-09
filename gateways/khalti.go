package gateways

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"

	"github.com/shopspring/decimal"

	"github.com/paygate-go/paygate"
)

// ============================================================
// Khalti (Nepal)
// directly with "Authorization: Key <secret>" (no SDK).
// ============================================================

// KhaltiGateway implements paygate.PaymentGateway for Khalti.
type KhaltiGateway struct {
	publicKey string // live_public_key / test_public_key (frontend widget; not used by ePayment REST)
	secretKey string // live_secret_key / test_secret_key — sent as "Key <secret>"
	mode      string // "sandbox" or "live"
}

// New constructs a KhaltiGateway from the merchant's stored settings.
//
// Settings keys:
//
//	public_key  — Khalti public key
//	secret_key  — Khalti secret key
//
//
//	enabled     — "1" / "0"
func NewKhalti(settings map[string]string) paygate.PaymentGateway {
	g := &KhaltiGateway{mode: "live"}
	if settings != nil {
		g.publicKey = settings["public_key"]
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
	resp, err := sharedHTTPClient.Do(req)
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

// khaltiPaisa converts rupees to paisa exactly like
func khaltiPaisa(amount decimal.Decimal) int64 {
	return amount.Mul(decimal.NewFromInt(100)).Round(0).IntPart()
}

// CreateCheckout initiates a Khalti ePayment and returns payment_url.
// POST {base}/epayment/initiate/
// with {return_url, website_url, amount (paisa), purchase_order_id,
// pidx as orders.txn_id and redirects to payment_url.
func (g *KhaltiGateway) CreateCheckout(ctx context.Context, order paygate.Order) (string, error) {
	if g.publicKey == "" || g.secretKey == "" {
		return "", fmt.Errorf("khalti: public_key and secret_key required")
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
		"purchase_order_id":   order.OrderID,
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

// HandleWebhook parses the Khalti return/callback (query/form params with
// pidx) and confirms the payment through the lookup API, exactly like
// means the payment succeeded.
func (g *KhaltiGateway) HandleWebhook(ctx context.Context, payload []byte, headers http.Header) (paygate.OrderResult, error) {
	if g.secretKey == "" {
		return paygate.OrderResult{}, fmt.Errorf("khalti: secret_key required")
	}

	// The ePayment return redirect carries pidx (+ purchase_order_id) as
	// query params; a JSON callback body with {"pidx": ...} is also accepted.
	pidx := ""
	fallbackOrderID := ""
	if vals, err := url.ParseQuery(string(payload)); err == nil {
		pidx = vals.Get("pidx")
		fallbackOrderID = vals.Get("purchase_order_id")
	}
	if pidx == "" {
		var body struct {
			Pidx string `json:"pidx"`
		}
		if err := json.Unmarshal(payload, &body); err == nil {
			pidx = body.Pidx
		}
	}
	if pidx == "" {
		return paygate.OrderResult{}, fmt.Errorf("khalti: pidx missing in callback payload")
	}

	var out struct {
		Pidx            string `json:"pidx"`
		Status          string `json:"status"`
		TransactionID   string `json:"transaction_id"`
		PurchaseOrderID string `json:"purchase_order_id"`
	}
	if err := g.khaltiCall(ctx, http.MethodPost, g.khaltiBase()+"/epayment/lookup/",
		map[string]any{"pidx": pidx}, &out); err != nil {
		return paygate.OrderResult{}, err
	}

	// Khalti lookup statuses: Completed, Pending, Initiated, Refunded,
	// unless the verification comes back with "Completed".
	status := paygate.StatusFailed
	switch out.Status {
	case "Completed":
		status = paygate.StatusSucceeded
	case "Refunded", "Partially refunded":
		status = paygate.StatusRefunded
	case "Pending", "Initiated", "Unknown":
		status = paygate.StatusPending
	}

	orderID := out.PurchaseOrderID
	if orderID == "" {
		orderID = fallbackOrderID
	}
	txnID := out.TransactionID
	if txnID == "" {
		txnID = pidx
	}
	return paygate.OrderResult{
		OrderID:       orderID,
		PaymentStatus: status,
		TransactionID: txnID,
		RawResponse:   payload,
	}, nil
}

// Refund issues a Khalti refund via the ePayment refund API:
// POST {base}/epayment/refund/ with {pidx, amount(paisa)}.
func (g *KhaltiGateway) Refund(ctx context.Context, order paygate.Order, amount decimal.Decimal) error {
	if g.secretKey == "" {
		return fmt.Errorf("khalti: secret_key required")
	}
	pidx := order.TransactionID
	if pidx == "" {
		return fmt.Errorf("khalti: pidx (transaction_id) required for refund")
	}
	if amount.LessThanOrEqual(decimal.Zero) {
		return fmt.Errorf("khalti: refund amount must be positive")
	}

	body := map[string]any{
		"pidx":   pidx,
		"amount": khaltiPaisa(amount),
	}
	var out struct {
		Pidx   string `json:"pidx"`
		Amount int64  `json:"amount"`
		Detail string `json:"detail"`
	}
	if err := g.khaltiCall(ctx, http.MethodPost, g.khaltiBase()+"/epayment/refund/", body, &out); err != nil {
		return err
	}
	return nil
}

func init() {
	paygate.DefaultRegistry().Register(NewKhalti(nil))
	paygate.RegisterFactory("khalti", NewKhalti)
}
