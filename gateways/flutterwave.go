package gateways

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/shopspring/decimal"

	"github.com/paygate-go/paygate"
)

// ============================================================
// Flutterwave (Africa)
// Standard checkout (POST /v3/payments) plus transaction verification
// (GET /v3/transactions/{id}/verify).
// ============================================================

// FlutterwaveGateway implements paygate.PaymentGateway for Flutterwave.
type FlutterwaveGateway struct {
	publicKey     string // FLWPUBK-..
	secretKey     string // FLWSECK-..
	encryptionKey string
	webhookHash   string // protects the Verif-Hash header
}

// NewFlutterwave constructs a FlutterwaveGateway from the merchant's stored settings.
//
// Settings keys:
//
//	public_key     — Flutterwave public key
//	secret_key     — Flutterwave secret key
//	encryption_key — Flutterwave encryption key
//	webhook_hash   — Flutterwave webhook secret hash
//	enabled        — "1" / "0"
func NewFlutterwave(settings map[string]string) paygate.PaymentGateway {
	g := &FlutterwaveGateway{}
	if settings != nil {
		g.publicKey = settings["public_key"]
		g.secretKey = settings["secret_key"]
		g.encryptionKey = settings["encryption_key"]
		g.webhookHash = settings["webhook_hash"]
	}
	return g
}

func (g *FlutterwaveGateway) Name() string { return "flutterwave" }

// flutterwaveAPIBase is overridable for tests.
var flutterwaveAPIBase = "https://api.flutterwave.com/v3"

// before starting a payment (planPayWithFlutterwave).
var flutterwaveSupportedCurrencies = map[string]bool{
	"GBP": true, "CAD": true, "XAF": true, "COP": true, "EGP": true, "EUR": true,
	"GHS": true, "USD": true, "KES": true, "IRN": true, "NGN": true, "RWF": true,
	"SLL": true, "ZAR": true, "TZS": true, "UGX": true, "XOF": true, "ZMW": true,
}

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
	resp, err := sharedHTTPClient.Do(req)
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
	if g.publicKey == "" || g.secretKey == "" {
		return "", fmt.Errorf("flutterwave: public_key and secret_key required")
	}
	if !flutterwaveSupportedCurrencies[strings.ToUpper(order.Currency)] {
		return "", fmt.Errorf("flutterwave: currency %s is not supported", order.Currency)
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
		"amount":       order.Amount,
		"currency":     order.Currency,
		"redirect_url": order.WebhookURL,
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

// HandleWebhook verifies a Flutterwave callback. Two flows are handled:
//   - the browser redirect to paygate.flutterwave.status with
//     status/tx_ref/transaction_id parameters (no signature — the customer
//     browser cannot be trusted anyway), and
//     GET /v3/transactions/{id}/verify and requiring data.status
//     "successful" before marking the order succeeded.
//
// Server-to-server webhooks additionally carry the Verif-Hash header, which
// must equal the configured webhook hash when present.
func (g *FlutterwaveGateway) HandleWebhook(ctx context.Context, payload []byte, headers http.Header) (paygate.OrderResult, error) {
	if sig := headers.Get("Verif-Hash"); sig != "" {
		if g.webhookHash == "" {
			return paygate.OrderResult{}, fmt.Errorf("flutterwave: webhook_hash not configured")
		}
		if sig != g.webhookHash {
			return paygate.OrderResult{}, fmt.Errorf("flutterwave: webhook hash mismatch")
		}
	}

	orderID := ""
	txnID := ""
	status := ""

	trimmed := strings.TrimSpace(string(payload))
	if strings.HasPrefix(trimmed, "{") {
		// JSON webhook: {"event": "charge.completed", "data": {id, tx_ref,
		// status, ...}}.
		var event struct {
			Event string `json:"event"`
			Data  struct {
				ID     int64  `json:"id"`
				TxRef  string `json:"tx_ref"`
				Status string `json:"status"`
			} `json:"data"`
		}
		if err := json.Unmarshal(payload, &event); err != nil {
			return paygate.OrderResult{}, fmt.Errorf("flutterwave: invalid webhook payload: %w", err)
		}
		orderID = event.Data.TxRef
		txnID = strconv.FormatInt(event.Data.ID, 10)
		status = event.Data.Status
	} else {
		form, err := url.ParseQuery(string(payload))
		if err != nil {
			return paygate.OrderResult{}, fmt.Errorf("flutterwave: invalid callback payload: %w", err)
		}
		orderID = form.Get("tx_ref")
		txnID = form.Get("transaction_id")
		if txnID == "" {
			txnID = form.Get("txn_id")
		}
		status = form.Get("status")
	}

	result := paygate.OrderResult{
		OrderID:       orderID,
		TransactionID: txnID,
		RawResponse:   payload,
	}
	// the amount, so neither does the port.
	if status != "successful" || txnID == "" || txnID == "0" {
		result.PaymentStatus = paygate.StatusFailed
		return result, nil
	}

	verified, err := g.flutterwaveVerify(ctx, txnID)
	if err != nil {
		return paygate.OrderResult{}, err
	}
	if verified {
		result.PaymentStatus = paygate.StatusSucceeded
	} else {
		result.PaymentStatus = paygate.StatusFailed
	}
	return result, nil
}

// flutterwaveVerify re-checks a transaction via
// GET /v3/transactions/{id}/verify — the exact call of
func (g *FlutterwaveGateway) flutterwaveVerify(ctx context.Context, txnID string) (bool, error) {
	if g.secretKey == "" {
		return false, fmt.Errorf("flutterwave: secret_key not configured")
	}
	var out struct {
		Status string `json:"status"`
		Data   struct {
			Status string `json:"status"`
			TxRef  string `json:"tx_ref"`
		} `json:"data"`
	}
	if err := g.flutterwaveCall(ctx, http.MethodGet, "/transactions/"+url.PathEscape(txnID)+"/verify", nil, &out); err != nil {
		return false, err
	}
	return out.Data.Status == "successful", nil
}

// this ports Flutterwave's public refund endpoint:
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
		map[string]any{"amount": amount}, &out); err != nil {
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
