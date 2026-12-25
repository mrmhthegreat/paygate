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
// Flutterwave (Africa)
// Standard checkout (POST /v3/payments) plus transaction verification
// (GET /v3/transactions/{id}/verify).
// ============================================================

// FlutterwaveGateway implements paygate.PaymentGateway for Flutterwave.
type FlutterwaveGateway struct {
	secretKey   string // FLWSECK-..
	webhookHash string // protects the Verif-Hash header
}

// NewFlutterwave constructs a FlutterwaveGateway from the merchant's stored settings.
//
// Settings keys:
//
//	secret_key     — Flutterwave secret key
//	webhook_hash   — Flutterwave webhook secret hash
func NewFlutterwave(settings map[string]string) paygate.PaymentGateway {
	g := &FlutterwaveGateway{}
	if settings != nil {
		g.secretKey = settings["secret_key"]
		g.webhookHash = settings["webhook_hash"]
	}
	return g
}

func (g *FlutterwaveGateway) Name() string { return "flutterwave" }

// flutterwaveAPIBase is overridable for tests.
var flutterwaveAPIBase = "https://api.flutterwave.com/v3"

// flutterwaveCall performs one Bearer-authenticated JSON REST call.
func (g *FlutterwaveGateway) flutterwaveCall(ctx context.Context, method, path string, body any, out any) error {
	var reader io.Reader
	if body != nil {
		buf, err := json.Marshal(body)
		if err != nil {
			return fmt.Errorf("flutterwave: encode request: %w", err)
		}
		reader = bytes.NewReader(buf)
	}
	req, err := http.NewRequestWithContext(ctx, method, flutterwaveAPIBase+path, reader)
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
		return fmt.Errorf("flutterwave: http: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode >= 400 {
		var errOut struct {
			Message string `json:"message"`
		}
		msg := string(respBody)
		if json.Unmarshal(respBody, &errOut) == nil && errOut.Message != "" {
			msg = errOut.Message
		}
		return fmt.Errorf("flutterwave: API returned %s: %s", resp.Status, truncate(msg, 300))
	}
	if out != nil && len(respBody) > 0 {
		if err := json.Unmarshal(respBody, out); err != nil {
			return fmt.Errorf("flutterwave: decode response: %w", err)
		}
	}
	return nil
}

// CreateCheckout creates a Flutterwave standard-checkout payment link
// (tx_ref, amount, currency, redirect_url, customer{email,name},
// customizations{title}) with the secret key, binding the order id in the
// redirect route.
func (g *FlutterwaveGateway) CreateCheckout(ctx context.Context, order paygate.Order) (string, error) {
	if g.secretKey == "" {
		return "", fmt.Errorf("flutterwave: secret_key required")
	}
	if order.Amount.LessThanOrEqual(decimal.Zero) {
		return "", fmt.Errorf("flutterwave: amount must be positive")
	}

	title := order.Description
	if title == "" {
		title = "Payment"
	}
	payload := map[string]any{
		"tx_ref":       order.OrderID,
		"amount":       jsonAmount(order.Amount),
		"currency":     order.Currency,
		"redirect_url": firstNonEmpty(order.RedirectURL, order.WebhookURL),
		"customer": map[string]string{
			"email": order.CustomerEmail,
			"name":  order.CustomerName,
		},
		"customizations": map[string]string{"title": title},
	}
	var out struct {
		Status  string `json:"status"`
		Message string `json:"message"`
		Data    struct {
			Link string `json:"link"`
		} `json:"data"`
	}
	if err := g.flutterwaveCall(ctx, http.MethodPost, "/payments", payload, &out); err != nil {
		return "", err
	}
	if out.Status != "success" || out.Data.Link == "" {
		msg := out.Message
		if msg == "" {
			msg = "payment link creation failed"
		}
		return "", fmt.Errorf("flutterwave: %s", truncate(msg, 300))
	}
	return out.Data.Link, nil
}

// HandleWebhook accepts Flutterwave's JSON webhook and the parameters of the
// browser redirect. Neither is trusted: the transaction is always fetched
// again with GET /v3/transactions/{id}/verify, and the order id and status
// come from that response. A Verif-Hash header is checked first when
// webhook_hash is configured.
func (g *FlutterwaveGateway) HandleWebhook(ctx context.Context, payload []byte, headers http.Header) (paygate.OrderResult, error) {
	trimmed := strings.TrimSpace(string(payload))
	txnID := ""
	if strings.HasPrefix(trimmed, "{") {
		if g.webhookHash != "" &&
			subtle.ConstantTimeCompare([]byte(headers.Get("Verif-Hash")), []byte(g.webhookHash)) != 1 {
			return paygate.OrderResult{}, fmt.Errorf("flutterwave: webhook hash mismatch")
		}
		var event struct {
			Data struct {
				ID flexString `json:"id"`
			} `json:"data"`
		}
		if err := json.Unmarshal(payload, &event); err != nil {
			return paygate.OrderResult{}, fmt.Errorf("flutterwave: invalid webhook payload: %w", err)
		}
		txnID = string(event.Data.ID)
	} else {
		form, err := url.ParseQuery(trimmed)
		if err != nil {
			return paygate.OrderResult{}, fmt.Errorf("flutterwave: invalid callback payload: %w", err)
		}
		txnID = form.Get("transaction_id")
	}
	if txnID == "" {
		return paygate.OrderResult{}, fmt.Errorf("flutterwave: transaction id missing in callback")
	}
	if g.secretKey == "" {
		return paygate.OrderResult{}, fmt.Errorf("flutterwave: secret_key not configured")
	}

	var out struct {
		Data struct {
			Status string `json:"status"`
			TxRef  string `json:"tx_ref"`
		} `json:"data"`
	}
	if err := g.flutterwaveCall(ctx, http.MethodGet, "/transactions/"+url.PathEscape(txnID)+"/verify", nil, &out); err != nil {
		return paygate.OrderResult{}, err
	}
	if out.Data.TxRef == "" {
		return paygate.OrderResult{}, fmt.Errorf("flutterwave: tx_ref missing in verify response")
	}
	status := paygate.StatusPending
	switch out.Data.Status {
	case "successful":
		status = paygate.StatusSucceeded
	case "failed":
		status = paygate.StatusFailed
	}
	return paygate.OrderResult{
		OrderID: out.Data.TxRef, PaymentStatus: status, TransactionID: txnID, RawResponse: payload,
	}, nil
}

// Refund issues a full or partial refund:
// POST /v3/transactions/{id}/refund with {amount}.
func (g *FlutterwaveGateway) Refund(ctx context.Context, order paygate.Order, amount decimal.Decimal) error {
	if g.secretKey == "" {
		return fmt.Errorf("flutterwave: secret_key required")
	}
	txnID := order.TransactionID
	if txnID == "" {
		return fmt.Errorf("flutterwave: no transaction id known for order %s", order.OrderID)
	}
	if amount.LessThanOrEqual(decimal.Zero) {
		return fmt.Errorf("flutterwave: refund amount must be positive")
	}
	var out struct {
		Status  string `json:"status"`
		Message string `json:"message"`
	}
	if err := g.flutterwaveCall(ctx, http.MethodPost, "/transactions/"+url.PathEscape(txnID)+"/refund",
		map[string]any{"amount": jsonAmount(amount)}, &out); err != nil {
		return err
	}
	if out.Status != "success" {
		msg := out.Message
		if msg == "" {
			msg = "refund failed"
		}
		return fmt.Errorf("flutterwave: %s", truncate(msg, 300))
	}
	return nil
}

func init() {
	paygate.DefaultRegistry().Register(NewFlutterwave(nil))
	paygate.RegisterFactory("flutterwave", NewFlutterwave)
}
