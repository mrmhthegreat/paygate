package gateways

import (
	"bytes"
	"context"
	"crypto/subtle"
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
// Xendit (Southeast Asia)
// HTTP client only (no \Xendit SDK).
// ============================================================

// XenditGateway implements paygate.PaymentGateway for Xendit.
type XenditGateway struct {
	apiKey       string // basic auth (api_key:)
	webhookToken string // X-Callback-Token header for verification
}

// NewXendit constructs an XenditGateway from the merchant's stored settings.
//
// Settings keys:
//
//	api_key        — Xendit secret API key
//	webhook_token  — Xendit webhook verification token
func NewXendit(settings map[string]string) paygate.PaymentGateway {
	g := &XenditGateway{}
	if settings != nil {
		g.apiKey = settings["api_key"]
		g.webhookToken = settings["webhook_token"]
	}
	return g
}

func (g *XenditGateway) Name() string { return "xendit" }

// xenditAPIBase is overridable for tests.
var xenditAPIBase = "https://api.xendit.co"

// xenditSupportedCurrencies is the API's supported-currency allow-list
var xenditSupportedCurrencies = map[string]bool{
	"IDR": true, "MYR": true, "PHP": true, "SGD": true, "THB": true, "USD": true, "VND": true,
}

// xenditCall performs one basic-auth JSON REST call against the Xendit API
func (g *XenditGateway) xenditCall(ctx context.Context, method, path string, body any, out any) error {
	var reader io.Reader
	if body != nil {
		buf, err := json.Marshal(body)
		if err != nil {
			return fmt.Errorf("xendit: encode request: %w", err)
		}
		reader = bytes.NewReader(buf)
	}
	req, err := http.NewRequestWithContext(ctx, method, xenditAPIBase+path, reader)
	if err != nil {
		return fmt.Errorf("xendit: %w", err)
	}
	req.SetBasicAuth(g.apiKey, "")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := doHTTP(req)
	if err != nil {
		return fmt.Errorf("xendit: http: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode >= 400 {
		msg := string(respBody)
		var errBody struct {
			Message string `json:"message"`
		}
		if json.Unmarshal(respBody, &errBody) == nil && errBody.Message != "" {
			msg = errBody.Message
		}
		return fmt.Errorf("xendit: API returned %s: %s", resp.Status, truncate(msg, 300))
	}
	if out != nil && len(respBody) > 0 {
		if err := json.Unmarshal(respBody, out); err != nil {
			return fmt.Errorf("xendit: decode response: %w", err)
		}
	}
	return nil
}

// CreateCheckout creates an Xendit invoice and returns the invoice URL.
// → POST /v2/invoices; the customer is redirected to invoice_url.
func (g *XenditGateway) CreateCheckout(ctx context.Context, order paygate.Order) (string, error) {
	if g.apiKey == "" {
		return "", fmt.Errorf("xendit: api_key required")
	}
	if order.Amount.LessThanOrEqual(decimal.Zero) {
		return "", fmt.Errorf("xendit: amount must be positive")
	}
	if !xenditSupportedCurrencies[strings.ToUpper(order.Currency)] {
		return "", fmt.Errorf("xendit: currency is not supported")
	}

	var payload struct {
		ExternalID         string          `json:"external_id"`
		PayerEmail         string          `json:"payer_email,omitempty"`
		Description        string          `json:"description"`
		Amount             json.RawMessage `json:"amount"`
		Currency           string          `json:"currency"`
		SuccessRedirectURL string          `json:"success_redirect_url,omitempty"`
		FailureRedirectURL string          `json:"failure_redirect_url,omitempty"`
	}
	payload.ExternalID = order.OrderID
	payload.PayerEmail = order.CustomerEmail
	payload.Description = firstNonEmpty(order.Description, "Payment for order "+order.OrderID)
	payload.Amount = json.RawMessage(order.Amount.String())
	payload.Currency = strings.ToUpper(order.Currency)
	payload.SuccessRedirectURL = order.RedirectURL
	payload.FailureRedirectURL = order.RedirectURL

	var out struct {
		ID         string `json:"id"`
		InvoiceURL string `json:"invoice_url"`
		Status     string `json:"status"`
	}
	if err := g.xenditCall(ctx, http.MethodPost, "/v2/invoices", &payload, &out); err != nil {
		return "", err
	}
	if out.InvoiceURL == "" {
		return "", fmt.Errorf("xendit: invoice_url missing in response")
	}
	return out.InvoiceURL, nil
}

// HandleWebhook verifies the X-Callback-Token header against the configured
// webhook token (constant-time compare — no signature computation; this is
// Xendit's documented webhook verification) and maps the invoice status.
// trusts the success_redirect_url query plus a getInvoice() re-fetch where
// only status "PAID" counts as success.
func (g *XenditGateway) HandleWebhook(ctx context.Context, payload []byte, headers http.Header) (paygate.OrderResult, error) {
	token := headers.Get("X-Callback-Token")
	if token == "" {
		return paygate.OrderResult{}, fmt.Errorf("xendit: missing X-Callback-Token header")
	}
	if g.webhookToken == "" {
		return paygate.OrderResult{}, fmt.Errorf("xendit: webhook_token not configured")
	}
	if subtle.ConstantTimeCompare([]byte(token), []byte(g.webhookToken)) != 1 {
		return paygate.OrderResult{}, fmt.Errorf("xendit: webhook token mismatch")
	}

	var body struct {
		ID         string `json:"id"`
		ExternalID string `json:"external_id"`
		Status     string `json:"status"`
	}
	if err := json.Unmarshal(payload, &body); err != nil {
		return paygate.OrderResult{}, fmt.Errorf("xendit: invalid webhook payload: %w", err)
	}
	// failed — EXPIRED is the documented failure terminal state, any
	// non-terminal status (PENDING etc.) stays pending.
	status := paygate.StatusPending
	switch body.Status {
	case "PAID", "SETTLED":
		status = paygate.StatusSucceeded
	case "EXPIRED":
		status = paygate.StatusFailed
	}
	if body.ExternalID == "" {
		return paygate.OrderResult{}, fmt.Errorf("xendit: event has no external_id: %w", paygate.ErrIgnored)
	}
	return paygate.OrderResult{
		OrderID:       body.ExternalID,
		PaymentStatus: status,
		TransactionID: body.ID,
		RawResponse:   payload,
	}, nil
}

// Refund issues a refund: POST /refunds {invoice_id | payment_request_id,
// amount, currency, reference_id, reason}. A zero amount refunds everything.
func (g *XenditGateway) Refund(ctx context.Context, order paygate.Order, amount decimal.Decimal) error {
	if g.apiKey == "" {
		return fmt.Errorf("xendit: api_key required")
	}
	paymentRef := order.TransactionID
	if paymentRef == "" {
		paymentRef = g.xenditInvoiceIDForOrder(ctx, order.OrderID)
	}
	if paymentRef == "" {
		return fmt.Errorf("xendit: no payment id known for order %s", order.OrderID)
	}

	var body struct {
		InvoiceID        *string         `json:"invoice_id,omitempty"`
		PaymentRequestID *string         `json:"payment_request_id,omitempty"`
		Amount           json.RawMessage `json:"amount,omitempty"`
		Currency         string          `json:"currency,omitempty"`
		ReferenceID      string          `json:"reference_id,omitempty"`
		Reason           string          `json:"reason,omitempty"`
	}
	if strings.HasPrefix(paymentRef, "pr-") {
		body.PaymentRequestID = &paymentRef
	} else {
		body.InvoiceID = &paymentRef
	}
	if amount.GreaterThan(decimal.Zero) {
		body.Amount = json.RawMessage(amount.String())
	}
	body.Currency = order.Currency
	body.ReferenceID = "refund-" + randomHex(12)
	body.Reason = "REQUESTED_BY_CUSTOMER"

	var out struct {
		ID     string `json:"id"`
		Status string `json:"status"`
	}
	if err := g.xenditCall(ctx, http.MethodPost, "/refunds", &body, &out); err != nil {
		return err
	}
	if out.Status == "FAILED" {
		return fmt.Errorf("xendit: refund failed")
	}
	if out.ID == "" {
		return fmt.Errorf("xendit: refund response missing refund id")
	}
	return nil
}

// xenditInvoiceIDForOrder resolves the invoice id for an order id via
// GET /v2/invoices?external_id=... (used when Refund is called without a
// stored txn id).
func (g *XenditGateway) xenditInvoiceIDForOrder(ctx context.Context, orderID string) string {
	if orderID == "" {
		return ""
	}
	var out []struct {
		ID         string `json:"id"`
		ExternalID string `json:"external_id"`
	}
	if err := g.xenditCall(ctx, http.MethodGet, "/v2/invoices?external_id="+url.QueryEscape(orderID), nil, &out); err != nil {
		return ""
	}
	for _, inv := range out {
		if inv.ExternalID == orderID {
			return inv.ID
		}
	}
	return ""
}

func init() {
	paygate.DefaultRegistry().Register(NewXendit(nil))
	paygate.RegisterFactory("xendit", NewXendit)
}
