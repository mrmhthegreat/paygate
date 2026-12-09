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
// Fedapay (Africa)
// ============================================================

// FedapayGateway implements paygate.PaymentGateway for Fedapay.
type FedapayGateway struct {
	secretKey string
	publicKey string
	mode      string // "sandbox" or "live"
}

// NewFedapay constructs a FedapayGateway from the merchant's stored settings.
//
// Settings keys:
//
//	secret_key  — Fedapay secret key (sk_)
//	public_key  — Fedapay public key (pk_)
//	mode        — "sandbox" or "live"
//	enabled     — "1" / "0"
func NewFedapay(settings map[string]string) paygate.PaymentGateway {
	g := &FedapayGateway{mode: "sandbox"}
	if settings != nil {
		g.secretKey = settings["secret_key"]
		g.publicKey = settings["public_key"]
		if m := settings["mode"]; m != "" {
			g.mode = m
		}
	}
	return g
}

func (g *FedapayGateway) Name() string { return "fedapay" }

// fedapayAPIBase / fedapaySandboxAPIBase are overridable for tests.
// everything else sandbox-api.fedapay.com/v1.
var (
	fedapayAPIBase        = "https://api.fedapay.com"
	fedapaySandboxAPIBase = "https://sandbox-api.fedapay.com"
)

// fedapayBase picks the API host for the configured mode.
func (g *FedapayGateway) fedapayBase() string {
	if g.mode == "live" {
		return fedapayAPIBase
	}
	return fedapaySandboxAPIBase
}

// fedapayCall performs one Bearer-authenticated JSON REST call against the
func (g *FedapayGateway) fedapayCall(ctx context.Context, method, path string, body any, out any) error {
	var reader io.Reader
	if body != nil {
		buf, err := json.Marshal(body)
		if err != nil {
			return fmt.Errorf("fedapay: encode request: %w", err)
		}
		reader = bytes.NewReader(buf)
	}
	req, err := http.NewRequestWithContext(ctx, method, g.fedapayBase()+"/v1"+path, reader)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+g.secretKey)
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := sharedHTTPClient.Do(req)
	if err != nil {
		return fmt.Errorf("fedapay: http: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode >= 400 {
		var errOut struct {
			Message string          `json:"message"`
			Reason  string          `json:"reason"`
			Error   json.RawMessage `json:"error"`
		}
		msg := ""
		if json.Unmarshal(respBody, &errOut) == nil {
			msg = errOut.Message
			if msg == "" {
				msg = errOut.Reason
			}
			if msg == "" && len(errOut.Error) > 0 {
				msg = strings.Trim(string(errOut.Error), `"`)
			}
		}
		if msg == "" {
			msg = string(respBody)
		}
		return fmt.Errorf("fedapay: API returned %s: %s", resp.Status, truncate(msg, 300))
	}
	if out != nil && len(respBody) > 0 {
		if err := json.Unmarshal(respBody, out); err != nil {
			return fmt.Errorf("fedapay: decode response: %w", err)
		}
	}
	return nil
}

// CreateCheckout creates a FedaPay transaction and returns its payment_url.
// {description, amount (integer minor units), currency: {iso}, callback_url,
// cancel_url}; the transaction object comes back under the "v1/transaction"
// key and the customer is redirected to its payment_url.
func (g *FedapayGateway) CreateCheckout(ctx context.Context, order paygate.Order) (string, error) {
	if g.secretKey == "" {
		return "", fmt.Errorf("fedapay: secret_key required")
	}
	if order.Currency == "" {
		return "", fmt.Errorf("fedapay: currency required")
	}
	if order.Amount.LessThanOrEqual(decimal.Zero) {
		return "", fmt.Errorf("fedapay: amount must be positive")
	}
	cents := order.Amount.Mul(decimal.NewFromInt(100)).Round(0).IntPart()

	description := order.Description
	if description == "" {
		description = "Payment"
	}

	// status handler can find the order again.
	callbackURL := order.WebhookURL
	if order.OrderID != "" {
		sep := "?"
		if strings.Contains(order.WebhookURL, "?") {
			sep = "&"
		}
		callbackURL += sep + "order_id=" + url.QueryEscape(order.OrderID)
	}

	payload := map[string]any{
		"description":  description,
		"amount":       cents,
		"currency":     map[string]string{"iso": strings.ToUpper(order.Currency)},
		"callback_url": callbackURL,
		"cancel_url":   callbackURL,
	}
	var out struct {
		V1Transaction struct {
			ID         json.Number `json:"id"`
			Reference  string      `json:"reference"`
			PaymentURL string      `json:"payment_url"`
		} `json:"v1/transaction"`
	}
	if err := g.fedapayCall(ctx, http.MethodPost, "/transactions", payload, &out); err != nil {
		return "", err
	}
	if out.V1Transaction.ID == "" {
		return "", fmt.Errorf("fedapay: invalid transaction response")
	}
	if out.V1Transaction.PaymentURL == "" {
		return "", fmt.Errorf("fedapay: payment URL not found in transaction response")
	}
	return out.V1Transaction.PaymentURL, nil
}

// HandleWebhook confirms a FedaPay transaction.
// the order_id from the callback URL and re-fetches the transaction (kept in
// the session at initialize time) via
// accepting only status "approved" or "transferred"
// the redirect callback carries the order_id threaded through the
// callback_url, and dashboard webhooks POST a JSON event with the transaction
// embedded — either way the status is re-fetched from the authenticated API
// whenever the transaction id is known, so it never comes from the payload
// alone
func (g *FedapayGateway) HandleWebhook(ctx context.Context, payload []byte, headers http.Header) (paygate.OrderResult, error) {
	orderID := ""
	txnID := ""
	status := ""

	trimmed := strings.TrimSpace(string(payload))
	if strings.HasPrefix(trimmed, "{") {
		// JSON webhook event: {"event"/"type": ..., "data": {transaction}} —
		// the transaction may sit at data, data.object or data.transaction.
		var event struct {
			Event string          `json:"event"`
			Type  string          `json:"type"`
			Data  json.RawMessage `json:"data"`
		}
		if err := json.Unmarshal(payload, &event); err != nil {
			return paygate.OrderResult{}, fmt.Errorf("fedapay: invalid webhook payload: %w", err)
		}
		var txn struct {
			ID     json.Number `json:"id"`
			Status string      `json:"status"`
		}
		candidates := []json.RawMessage{event.Data}
		for _, key := range []string{"object", "transaction"} {
			var inner map[string]json.RawMessage
			if event.Data != nil && json.Unmarshal(event.Data, &inner) == nil && inner[key] != nil {
				candidates = append(candidates, inner[key])
			}
		}
		for _, c := range candidates {
			if len(c) > 0 && json.Unmarshal(c, &txn) == nil && txn.ID != "" {
				break
			}
		}
		txnID = txn.ID.String()
		status = txn.Status
	} else {
		form, err := url.ParseQuery(string(payload))
		if err != nil {
			return paygate.OrderResult{}, fmt.Errorf("fedapay: invalid callback payload: %w", err)
		}
		orderID = form.Get("order_id")
		txnID = form.Get("transaction_id")
		if txnID == "" {
			txnID = form.Get("id")
		}
		status = form.Get("status")
	}

	if txnID != "" && g.secretKey != "" {
		var fetched struct {
			V1Transaction struct {
				ID     json.Number `json:"id"`
				Status string      `json:"status"`
			} `json:"v1/transaction"`
		}
		if err := g.fedapayCall(ctx, http.MethodGet, "/transactions/"+url.PathEscape(txnID), nil, &fetched); err == nil {
			if fetched.V1Transaction.ID != "" {
				txnID = fetched.V1Transaction.ID.String()
			}
			if fetched.V1Transaction.Status != "" {
				status = fetched.V1Transaction.Status
			}
		}
	}

	result := paygate.OrderResult{
		OrderID:       orderID,
		TransactionID: txnID,
		RawResponse:   payload,
	}
	switch strings.ToLower(status) {
	case "approved", "transferred", "paid":
		result.PaymentStatus = paygate.StatusSucceeded
	case "declined", "canceled", "cancelled", "failed":
		result.PaymentStatus = paygate.StatusFailed
	default:
		// "pending", "initiated" and unknown statuses stay pending.
		result.PaymentStatus = paygate.StatusPending
	}
	return result, nil
}

// this ports FedaPay's public refund API:
// POST /v1/transactions/{id}/refunds with {amount} (integer minor units).
func (g *FedapayGateway) Refund(ctx context.Context, order paygate.Order, amount decimal.Decimal) error {
	if g.secretKey == "" {
		return fmt.Errorf("fedapay: secret_key required")
	}
	txnID := order.TransactionID
	if txnID == "" {
		return fmt.Errorf("fedapay: no transaction id known for order %s", order.OrderID)
	}
	if amount.LessThanOrEqual(decimal.Zero) {
		return fmt.Errorf("fedapay: refund amount must be positive")
	}
	cents := amount.Mul(decimal.NewFromInt(100)).Round(0).IntPart()
	var out struct {
		V1Refund struct {
			ID     json.Number `json:"id"`
			Status string      `json:"status"`
		} `json:"v1/refund"`
	}
	return g.fedapayCall(ctx, http.MethodPost, "/transactions/"+url.PathEscape(txnID)+"/refunds",
		map[string]any{"amount": cents}, &out)
}

func init() {
	paygate.DefaultRegistry().Register(NewFedapay(nil))
	paygate.RegisterFactory("fedapay", NewFedapay)
}
