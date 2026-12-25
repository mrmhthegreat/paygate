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

	"github.com/mrmhthegreat/paygate"
)

// ============================================================
// Fedapay (Africa)
// ============================================================

// FedapayGateway implements paygate.PaymentGateway for Fedapay.
type FedapayGateway struct {
	secretKey string
	mode      string // "sandbox" or "live"
}

// NewFedapay constructs a FedapayGateway from the merchant's stored settings.
//
// Settings keys:
//
//	secret_key  — Fedapay secret key (sk_)
//	mode        — "sandbox" or "live"
func NewFedapay(settings map[string]string) paygate.PaymentGateway {
	g := &FedapayGateway{mode: "sandbox"}
	if settings != nil {
		g.secretKey = settings["secret_key"]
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
	resp, err := doHTTP(req)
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
// {description, amount (an integer; whole francs for XOF), currency: {iso},
// callback_url, custom_metadata}; the transaction object comes back under the "v1/transaction"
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
	description := order.Description
	if description == "" {
		description = "Payment"
	}

	payload := map[string]any{
		"description":  description,
		"amount":       paygate.MinorUnits(order.Amount, order.Currency),
		"currency":     map[string]string{"iso": strings.ToUpper(order.Currency)},
		"callback_url": firstNonEmpty(order.WebhookURL, order.RedirectURL),
		// Read back in HandleWebhook to find the order.
		"custom_metadata": map[string]string{"order_id": order.OrderID},
	}
	if order.CustomerEmail != "" {
		first, last := splitName(order.CustomerName)
		payload["customer"] = map[string]string{
			"email": order.CustomerEmail, "firstname": first, "lastname": last,
		}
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
	if out.V1Transaction.PaymentURL != "" {
		return out.V1Transaction.PaymentURL, nil
	}
	// The payment page is otherwise created by a separate call.
	var token struct {
		URL string `json:"url"`
	}
	if err := g.fedapayCall(ctx, http.MethodPost,
		"/transactions/"+url.PathEscape(out.V1Transaction.ID.String())+"/token", nil, &token); err != nil {
		return "", err
	}
	if token.URL == "" {
		return "", fmt.Errorf("fedapay: payment URL missing in token response")
	}
	return token.URL, nil
}

// HandleWebhook takes only the transaction id from the callback, either a
// JSON event or the id parameter of the browser return, and reads the status
// and order id back from the API.
func (g *FedapayGateway) HandleWebhook(ctx context.Context, payload []byte, headers http.Header) (paygate.OrderResult, error) {
	if g.secretKey == "" {
		return paygate.OrderResult{}, fmt.Errorf("fedapay: secret_key required")
	}
	txnID := ""
	if strings.HasPrefix(strings.TrimSpace(string(payload)), "{") {
		type object struct {
			ID flexString `json:"id"`
		}
		var event struct {
			Entity object `json:"entity"`
			Data   struct {
				object
				Object      object `json:"object"`
				Transaction object `json:"transaction"`
			} `json:"data"`
		}
		if err := json.Unmarshal(payload, &event); err != nil {
			return paygate.OrderResult{}, fmt.Errorf("fedapay: invalid webhook payload: %w", err)
		}
		txnID = firstNonEmpty(string(event.Entity.ID), string(event.Data.Transaction.ID),
			string(event.Data.Object.ID), string(event.Data.ID))
	} else {
		form, err := url.ParseQuery(string(payload))
		if err != nil {
			return paygate.OrderResult{}, fmt.Errorf("fedapay: invalid callback payload: %w", err)
		}
		txnID = firstNonEmpty(form.Get("id"), form.Get("transaction_id"))
	}
	if txnID == "" {
		return paygate.OrderResult{}, fmt.Errorf("fedapay: transaction id missing in callback")
	}

	var fetched struct {
		V1Transaction struct {
			Status            string  `json:"status"`
			MerchantReference string  `json:"merchant_reference"`
			CustomMetadata    flexMap `json:"custom_metadata"`
		} `json:"v1/transaction"`
	}
	if err := g.fedapayCall(ctx, http.MethodGet, "/transactions/"+url.PathEscape(txnID), nil, &fetched); err != nil {
		return paygate.OrderResult{}, err
	}
	txn := fetched.V1Transaction
	orderID := firstNonEmpty(txn.CustomMetadata["order_id"], txn.MerchantReference)
	if orderID == "" {
		return paygate.OrderResult{}, fmt.Errorf("fedapay: transaction %s has no order id: %w", txnID, paygate.ErrIgnored)
	}
	status := paygate.StatusPending
	switch strings.ToLower(txn.Status) {
	case "approved", "transferred":
		status = paygate.StatusSucceeded
	case "refunded", "approved_partially_refunded", "transferred_partially_refunded":
		status = paygate.StatusRefunded
	case "declined", "canceled", "cancelled", "failed", "expired":
		status = paygate.StatusFailed
	}
	return paygate.OrderResult{
		OrderID: orderID, PaymentStatus: status, TransactionID: txnID, RawResponse: payload,
	}, nil
}

// Refund issues a refund: POST /v1/transactions/{id}/refunds with {amount}.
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
	var out struct {
		V1Refund struct {
			ID     json.Number `json:"id"`
			Status string      `json:"status"`
		} `json:"v1/refund"`
	}
	return g.fedapayCall(ctx, http.MethodPost, "/transactions/"+url.PathEscape(txnID)+"/refunds",
		map[string]any{"amount": paygate.MinorUnits(amount, order.Currency)}, &out)
}

func init() {
	paygate.DefaultRegistry().Register(NewFedapay(nil))
	paygate.RegisterFactory("fedapay", NewFedapay)
}
