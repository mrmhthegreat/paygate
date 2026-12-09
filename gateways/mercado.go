package gateways

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"

	"github.com/shopspring/decimal"

	"github.com/paygate-go/paygate"
)

// ============================================================
// Mercado Pago (Latin America)
// HTTP client only — Checkout Pro (preferences) REST API with a Bearer
// access token (no mercadopago SDK).
// ============================================================

// MercadoGateway implements paygate.PaymentGateway for Mercado Pago.
type MercadoGateway struct {
	accessToken string // APP_USR-... / TEST-... bearer token
	publicKey   string // APP_USR-... public key (client-side widgets)
	mode        string // "sandbox" or "live"
}

// New constructs a MercadoGateway from the merchant's stored settings.
//
// Settings keys:
//
//	access_token — Mercado Pago access token (APP_USR-...)
//	public_key   — Mercado Pago public key (APP_USR-...)
//
//
//	enabled      — "1" / "0"
func NewMercado(settings map[string]string) paygate.PaymentGateway {
	g := &MercadoGateway{mode: "sandbox"}
	if settings != nil {
		g.accessToken = settings["access_token"]
		g.publicKey = settings["public_key"]
		if m := settings["mode"]; m == "sandbox" || m == "live" {
			g.mode = m
		}
	}
	return g
}

func (g *MercadoGateway) Name() string { return "mercado" }

// Overridable for tests.
var mercadoAPIBase = "https://api.mercadopago.com"

// mercadoCall performs one Bearer-token JSON REST call against the
func (g *MercadoGateway) mercadoCall(ctx context.Context, method, path string, body any, out any) error {
	var reader io.Reader
	if body != nil {
		buf, err := json.Marshal(body)
		if err != nil {
			return fmt.Errorf("mercado: encode request: %w", err)
		}
		reader = bytes.NewReader(buf)
	}
	req, err := http.NewRequestWithContext(ctx, method, mercadoAPIBase+path, reader)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+g.accessToken)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Accept", "application/json")
	resp, err := sharedHTTPClient.Do(req)
	if err != nil {
		return fmt.Errorf("mercado: http: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode >= 400 {
		// Error shape: {message, cause:[{description}], error, ...}
		var errOut struct {
			Message string `json:"message"`
			Error   string `json:"error"`
		}
		_ = json.Unmarshal(respBody, &errOut)
		if errOut.Message != "" {
			return fmt.Errorf("mercado: %s", errOut.Message)
		}
		if errOut.Error != "" {
			return fmt.Errorf("mercado: %s", errOut.Error)
		}
		return fmt.Errorf("mercado: API returned %s: %s", resp.Status, truncate(string(respBody), 300))
	}
	if out != nil && len(respBody) > 0 {
		if err := json.Unmarshal(respBody, out); err != nil {
			return fmt.Errorf("mercado: decode response: %w", err)
		}
	}
	return nil
}

// CreateCheckout creates a Checkout Pro preference and returns the
// POST /checkout/preferences with
// {items, back_urls, auto_return, payer}; the reply carries id +
// to the chosen init_point.
func (g *MercadoGateway) CreateCheckout(ctx context.Context, order paygate.Order) (string, error) {
	if g.accessToken == "" {
		return "", fmt.Errorf("mercado: access_token required")
	}
	if order.Amount.LessThanOrEqual(decimal.Zero) {
		return "", fmt.Errorf("mercado: amount must be positive")
	}
	if order.Currency == "" {
		return "", fmt.Errorf("mercado: currency required")
	}

	unitPrice, _ := order.Amount.Float64()

	// all back_urls pointing at our return URL, auto_return "all".
	// are inert and omitted here.)
	preference := map[string]any{
		"items": []any{map[string]any{
			"title":       mercadoItemTitle(order),
			"quantity":    1,
			"unit_price":  unitPrice,
			"currency_id": order.Currency,
		}},
		"back_urls": map[string]any{
			"success": order.RedirectURL,
			"failure": order.RedirectURL,
			"pending": order.RedirectURL,
		},
		"auto_return": "all",
		"payer": map[string]any{
			"name":  order.CustomerName,
			"email": order.CustomerEmail,
		},
	}
	// dispatcher is stateless, so external_reference + notification_url
	// carry the order id into the webhook instead.
	if order.OrderID != "" {
		preference["external_reference"] = order.OrderID
	}
	if order.WebhookURL != "" {
		preference["notification_url"] = order.WebhookURL
	}

	var out struct {
		ID               string `json:"id"`
		InitPoint        string `json:"init_point"`
		SandboxInitPoint string `json:"sandbox_init_point"`
	}
	if err := g.mercadoCall(ctx, http.MethodPost, "/checkout/preferences", preference, &out); err != nil {
		return "", err
	}
	initPoint := out.InitPoint
	if g.mode == "sandbox" {
		initPoint = out.SandboxInitPoint
	}
	if initPoint == "" {
		return "", fmt.Errorf("mercado: init_point missing in preference response")
	}
	return initPoint, nil
}

func mercadoItemTitle(order paygate.Order) string {
	if order.Description != "" {
		return order.Description
	}
	return "Payment"
}

// mercadoFirstNonEmpty returns the first non-empty argument ("" when all empty).
func mercadoFirstNonEmpty(values ...string) string {
	for _, v := range values {
		if v != "" {
			return v
		}
	}
	return ""
}

// HandleWebhook parses the Mercado Pago callback and confirms the payment
// take the payment id (webhook "data.id" or callback "payment_id"),
// GET /v1/payments/{id} and map status ("approved" → succeeded,
// "rejected" → failed, "refunded" → refunded).
func (g *MercadoGateway) HandleWebhook(ctx context.Context, payload []byte, headers http.Header) (paygate.OrderResult, error) {
	if g.accessToken == "" {
		return paygate.OrderResult{}, fmt.Errorf("mercado: access_token required")
	}

	// Two callback shapes:
	//  1. IPN/webhook: JSON {"action":"paygate.updated","data":{"id":"..."}}.
	//  2. Checkout Pro return redirect: query params (status, payment_id,
	paymentID := ""
	orderID := ""
	status := ""
	var webhook struct {
		Action string `json:"action"`
		Type   string `json:"type"`
		Data   struct {
			ID any `json:"id"`
		} `json:"data"`
	}
	if err := json.Unmarshal(payload, &webhook); err == nil && webhook.Data.ID != nil {
		paymentID = fmt.Sprintf("%v", webhook.Data.ID)
	} else if vals, err := url.ParseQuery(string(payload)); err == nil {
		paymentID = mercadoFirstNonEmpty(vals.Get("data.id"), vals.Get("payment_id"), vals.Get("collection_id"))
		orderID = mercadoFirstNonEmpty(vals.Get("external_reference"), vals.Get("order_id"))
		status = mercadoFirstNonEmpty(vals.Get("status"), vals.Get("collection_status"))
	}

	if paymentID != "" {
		// Confirm with the API like isPaymentApproved().
		var p struct {
			ID                string `json:"id"`
			Status            string `json:"status"`
			ExternalReference string `json:"external_reference"`
		}
		if err := g.mercadoCall(ctx, http.MethodGet, "/v1/payments/"+url.PathEscape(paymentID), nil, &p); err != nil {
			return paygate.OrderResult{}, err
		}
		if p.ExternalReference != "" {
			orderID = p.ExternalReference
		}
		return paygate.OrderResult{
			OrderID:       orderID,
			PaymentStatus: mercadoMapStatus(p.Status),
			TransactionID: mercadoFirstNonEmpty(p.ID, paymentID),
			RawResponse:   payload,
		}, nil
	}

	// No payment id (e.g. plain redirect without collection_id): map the
	if status == "" && orderID == "" {
		return paygate.OrderResult{}, fmt.Errorf("mercado: payment id missing in callback payload")
	}
	return paygate.OrderResult{
		OrderID:       orderID,
		PaymentStatus: mercadoMapStatus(status),
		TransactionID: paymentID,
		RawResponse:   payload,
	}, nil
}

// mercadoMapStatus maps a Mercado Pago payment status onto our status
// the other strings are the documented Checkout Pro statuses.
func mercadoMapStatus(status string) string {
	switch status {
	case "approved":
		return paygate.StatusSucceeded
	case "refunded", "charged_back":
		return paygate.StatusRefunded
	case "rejected", "cancelled":
		return paygate.StatusFailed
	default: // pending, in_process, in_mediation, ...
		return paygate.StatusPending
	}
}

// Refund issues a Mercado Pago refund via the Refunds API:
// POST /v1/payments/{id}/refunds with {amount} (amount omitted → full
// public REST API.
func (g *MercadoGateway) Refund(ctx context.Context, order paygate.Order, amount decimal.Decimal) error {
	if g.accessToken == "" {
		return fmt.Errorf("mercado: access_token required")
	}
	paymentID := order.TransactionID
	if paymentID == "" {
		return fmt.Errorf("mercado: payment_id (transaction_id) required for refund")
	}

	var body any
	if amount.GreaterThan(decimal.Zero) {
		refundAmount, _ := amount.Float64()
		body = map[string]any{"amount": refundAmount}
	}
	var out struct {
		ID     any    `json:"id"`
		Status string `json:"status"`
	}
	return g.mercadoCall(ctx, http.MethodPost,
		"/v1/payments/"+url.PathEscape(paymentID)+"/refunds", body, &out)
}

func init() {
	paygate.DefaultRegistry().Register(NewMercado(nil))
	paygate.RegisterFactory("mercado", NewMercado)
}
