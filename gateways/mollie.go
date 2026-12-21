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

	"github.com/mrmhthegreat/paygate"
)

// ============================================================
// Mollie (EU)
// HTTP client only — Mollie Payments v2 REST API with a Bearer API key
// ============================================================

// MollieGateway implements paygate.PaymentGateway for Mollie.
type MollieGateway struct {
	apiKey string // live_... / test_...
}

// NewMollie constructs a MollieGateway from the merchant's stored settings.
//
// Settings keys:
//
//	api_key  — Mollie API key (used for all API calls)
func NewMollie(settings map[string]string) paygate.PaymentGateway {
	g := &MollieGateway{}
	if settings != nil {
		g.apiKey = settings["api_key"]
	}
	return g
}

func (g *MollieGateway) Name() string { return "mollie" }

// mollieAPIBase is overridable for tests.
var mollieAPIBase = "https://api.mollie.com"

// mollieCall performs one Bearer-token JSON REST call against the Mollie
// <api key>; error detail surfaced as "Mollie API Error: <detail>").
func (g *MollieGateway) mollieCall(ctx context.Context, method, path string, body any, out any) error {
	var reader io.Reader
	if body != nil {
		buf, err := json.Marshal(body)
		if err != nil {
			return fmt.Errorf("mollie: encode request: %w", err)
		}
		reader = bytes.NewReader(buf)
	}
	req, err := http.NewRequestWithContext(ctx, method, mollieAPIBase+path, reader)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+g.apiKey)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Accept", "application/json")
	resp, err := doHTTP(req)
	if err != nil {
		return fmt.Errorf("mollie: http: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode >= 400 {
		var errOut struct {
			Detail  string `json:"detail"`
			Message string `json:"message"`
		}
		_ = json.Unmarshal(respBody, &errOut)
		if errOut.Detail != "" {
			return fmt.Errorf("mollie: %s", errOut.Detail)
		}
		if errOut.Message != "" {
			return fmt.Errorf("mollie: %s", errOut.Message)
		}
		return fmt.Errorf("mollie: API returned %s: %s", resp.Status, truncate(string(respBody), 300))
	}
	if out != nil && len(respBody) > 0 {
		if err := json.Unmarshal(respBody, out); err != nil {
			return fmt.Errorf("mollie: decode response: %w", err)
		}
	}
	return nil
}

// CreateCheckout creates a Mollie payment and returns the checkout URL.
// POST /v2/payments with
// {amount: {currency, value: "10.00"}, description, redirectUrl, webhookUrl}; the
// order id travels in metadata.
func (g *MollieGateway) CreateCheckout(ctx context.Context, order paygate.Order) (string, error) {
	if g.apiKey == "" {
		return "", fmt.Errorf("mollie: api_key required")
	}
	if order.Currency == "" {
		return "", fmt.Errorf("mollie: currency required")
	}
	if order.Amount.LessThanOrEqual(decimal.Zero) {
		return "", fmt.Errorf("mollie: amount must be positive")
	}
	if order.RedirectURL == "" {
		return "", fmt.Errorf("mollie: redirect_url required")
	}

	description := order.Description
	if description == "" {
		description = "Payment"
	}
	body := map[string]any{
		"amount": map[string]any{
			"currency": order.Currency,
			"value":    paygate.FormatAmount(order.Amount, order.Currency),
		},
		"description": description,
		"redirectUrl": order.RedirectURL,
		"metadata":    map[string]any{"order_id": order.OrderID},
	}
	if order.WebhookURL != "" {
		body["webhookUrl"] = order.WebhookURL
	}

	var out struct {
		ID    string `json:"id"`
		Links struct {
			Checkout struct {
				Href string `json:"href"`
			} `json:"checkout"`
		} `json:"_links"`
	}
	if err := g.mollieCall(ctx, http.MethodPost, "/v2/payments", body, &out); err != nil {
		return "", err
	}
	if out.Links.Checkout.Href == "" {
		return "", fmt.Errorf("mollie: checkout URL missing in payment response")
	}
	return out.Links.Checkout.Href, nil
}

// HandleWebhook reads the payment id Mollie posts and fetches the payment
// from the API, which is the only source for its status and order id.
func (g *MollieGateway) HandleWebhook(ctx context.Context, payload []byte, headers http.Header) (paygate.OrderResult, error) {
	if g.apiKey == "" {
		return paygate.OrderResult{}, fmt.Errorf("mollie: api_key required")
	}

	vals, err := url.ParseQuery(string(payload))
	if err != nil {
		return paygate.OrderResult{}, fmt.Errorf("mollie: invalid webhook payload: %w", err)
	}
	paymentID := vals.Get("id")
	if paymentID == "" {
		return paygate.OrderResult{}, fmt.Errorf("mollie: id missing in webhook payload")
	}

	var out struct {
		ID       string          `json:"id"`
		Status   string          `json:"status"`
		Metadata json.RawMessage `json:"metadata"`
		// A refunded payment keeps the status "paid".
		AmountRefunded struct {
			Value decimal.Decimal `json:"value"`
		} `json:"amountRefunded"`
	}
	if err := g.mollieCall(ctx, http.MethodGet, "/v2/payments/"+url.PathEscape(paymentID), nil, &out); err != nil {
		return paygate.OrderResult{}, err
	}

	status := paygate.StatusPending
	switch out.Status {
	case "paid":
		status = paygate.StatusSucceeded
		if out.AmountRefunded.Value.GreaterThan(decimal.Zero) {
			status = paygate.StatusRefunded
		}
	case "failed", "canceled", "expired":
		status = paygate.StatusFailed
	}

	// metadata is echoed back verbatim; we sent {"order_id": ...}.
	orderID := ""
	if len(out.Metadata) > 0 {
		var meta struct {
			OrderID string `json:"order_id"`
		}
		if err := json.Unmarshal(out.Metadata, &meta); err == nil && meta.OrderID != "" {
			orderID = meta.OrderID
		} else {
			var metaStr string
			if json.Unmarshal(out.Metadata, &metaStr) == nil {
				orderID = metaStr
			}
		}
	}
	if orderID == "" {
		return paygate.OrderResult{}, fmt.Errorf("mollie: payment %s has no order id: %w", out.ID, paygate.ErrIgnored)
	}
	return paygate.OrderResult{
		OrderID:       orderID,
		PaymentStatus: status,
		TransactionID: out.ID,
		RawResponse:   payload,
	}, nil
}

// Refund issues a Mollie refund via the Refunds API:
// POST /v2/payments/{id}/refunds with {amount: {currency, value}}
// implemented from the public REST API.
func (g *MollieGateway) Refund(ctx context.Context, order paygate.Order, amount decimal.Decimal) error {
	if g.apiKey == "" {
		return fmt.Errorf("mollie: api_key required")
	}
	paymentID := order.TransactionID
	if paymentID == "" {
		return fmt.Errorf("mollie: payment_id (transaction_id) required for refund")
	}

	if !amount.GreaterThan(decimal.Zero) {
		amount = order.Amount // full refund
	}
	if order.Currency == "" || !amount.GreaterThan(decimal.Zero) {
		return fmt.Errorf("mollie: amount and currency required for refund")
	}
	body := map[string]any{
		"amount": map[string]any{
			"currency": order.Currency,
			"value":    paygate.FormatAmount(amount, order.Currency),
		},
	}
	var out struct {
		ID     string `json:"id"`
		Status string `json:"status"`
	}
	return g.mollieCall(ctx, http.MethodPost,
		"/v2/payments/"+url.PathEscape(paymentID)+"/refunds", body, &out)
}

func init() {
	paygate.DefaultRegistry().Register(NewMollie(nil))
	paygate.RegisterFactory("mollie", NewMollie)
}
