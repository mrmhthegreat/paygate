package gateways

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha512"
	"encoding/hex"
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
// Paystack (Nigeria / Africa)
// Server-side transaction creation (POST /transaction/initialize →
// data.authorization_url) with confirmation via
// GET /transaction/verify/{reference}.
// ============================================================

// PaystackGateway implements paygate.PaymentGateway for Paystack.
type PaystackGateway struct {
	publicKey   string // pk_live_... / pk_test_...
	secretKey   string // sk_live_... / sk_test_...
	webhookHash string // signs the x-paystack-signature header
}

// NewPaystack constructs a PaystackGateway from the merchant's stored settings.
//
// Settings keys:
//
//	public_key    — Paystack public key
//	secret_key    — Paystack secret key
//	webhook_hash  — Paystack webhook secret hash (your custom secret)
//	enabled       — "1" / "0"
func NewPaystack(settings map[string]string) paygate.PaymentGateway {
	g := &PaystackGateway{}
	if settings != nil {
		g.publicKey = settings["public_key"]
		g.secretKey = settings["secret_key"]
		g.webhookHash = settings["webhook_hash"]
	}
	return g
}

func (g *PaystackGateway) Name() string { return "paystack" }

// paystackAPIBase is overridable for tests.
var paystackAPIBase = "https://api.paystack.co"

// paystackKobo converts an amount into Paystack's smallest unit (kobo for
func paystackKobo(amount decimal.Decimal) int64 {
	f, _ := amount.Mul(decimal.NewFromInt(100)).Float64()
	return int64(f + 0.5)
}

// paystackCall performs one bearer-auth JSON REST call against the Paystack API.
func (g *PaystackGateway) paystackCall(ctx context.Context, method, path string, body any, out any) error {
	var reader io.Reader
	if body != nil {
		buf, err := json.Marshal(body)
		if err != nil {
			return fmt.Errorf("paystack: encode request: %w", err)
		}
		reader = bytes.NewReader(buf)
	}
	req, err := http.NewRequestWithContext(ctx, method, paystackAPIBase+path, reader)
	if err != nil {
		return fmt.Errorf("paystack: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+g.secretKey)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := sharedHTTPClient.Do(req)
	if err != nil {
		return fmt.Errorf("paystack: http: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode >= 400 {
		return fmt.Errorf("paystack: API returned %s: %s", resp.Status, truncate(string(respBody), 300))
	}
	if out != nil && len(respBody) > 0 {
		if err := json.Unmarshal(respBody, out); err != nil {
			return fmt.Errorf("paystack: decode response: %w", err)
		}
	}
	return nil
}

// paystackCustomField is one metadata.custom_fields entry .
type paystackCustomField struct {
	DisplayName  string `json:"display_name"`
	VariableName string `json:"variable_name"`
	Value        string `json:"value"`
}

// CreateCheckout initializes a Paystack transaction and returns the
// authorization URL.
// PaystackPop.setup({key, email, amount, currency, ref, metadata,
// callback_url}); this adapter performs the equivalent server-side
// POST /transaction/initialize.
func (g *PaystackGateway) CreateCheckout(ctx context.Context, order paygate.Order) (string, error) {
	if g.secretKey == "" {
		return "", fmt.Errorf("paystack: secret_key required")
	}
	if order.Amount.LessThanOrEqual(decimal.Zero) {
		return "", fmt.Errorf("paystack: amount must be positive")
	}
	if order.CustomerEmail == "" {
		return "", fmt.Errorf("paystack: customer email required")
	}
	callbackURL := order.RedirectURL
	if callbackURL == "" {
		callbackURL = order.WebhookURL
	}

	var payload struct {
		Reference   string `json:"reference"`
		Amount      int64  `json:"amount"`
		Currency    string `json:"currency,omitempty"`
		Email       string `json:"email"`
		CallbackURL string `json:"callback_url,omitempty"`
		Metadata    struct {
			OrderID      string                `json:"order_id,omitempty"`
			CustomFields []paystackCustomField `json:"custom_fields,omitempty"`
		} `json:"metadata,omitempty"`
	}
	payload.Reference = order.OrderID
	payload.Amount = paystackKobo(order.Amount)
	payload.Currency = order.Currency
	payload.Email = order.CustomerEmail
	payload.CallbackURL = callbackURL
	payload.Metadata.OrderID = order.OrderID
	payload.Metadata.CustomFields = []paystackCustomField{
		{DisplayName: "Email", VariableName: "email", Value: order.CustomerEmail},
	}

	var out struct {
		Status  bool   `json:"status"`
		Message string `json:"message"`
		Data    struct {
			AuthorizationURL string `json:"authorization_url"`
			AccessCode       string `json:"access_code"`
			Reference        string `json:"reference"`
		} `json:"data"`
	}
	if err := g.paystackCall(ctx, http.MethodPost, "/transaction/initialize", &payload, &out); err != nil {
		return "", err
	}
	if !out.Status {
		return "", fmt.Errorf("paystack: initialize failed: %s", out.Message)
	}
	if out.Data.AuthorizationURL == "" {
		return "", fmt.Errorf("paystack: authorization_url missing in response")
	}
	return out.Data.AuthorizationURL, nil
}

// paystackWebhook is the subset of a Paystack webhook event we read.
type paystackWebhook struct {
	Event string `json:"event"`
	Data  struct {
		Reference string      `json:"reference"`
		ID        json.Number `json:"id"`
		Status    string      `json:"status"`
	} `json:"data"`
}

// HandleWebhook handles both of Paystack's async confirmations:
//
//   - the JSON webhook (X-Paystack-Signature = HMAC-SHA512 hex of the raw
//     body keyed with the webhook hash — Paystack signs with the secret key,
//     so the hash falls back to it), and
//
//   - the form-encoded browser callback carrying reference / trxref, which
//
//     GET /transaction/verify/{reference}.
func (g *PaystackGateway) HandleWebhook(ctx context.Context, payload []byte, headers http.Header) (paygate.OrderResult, error) {
	trimmed := bytes.TrimSpace(payload)
	if len(trimmed) > 0 && trimmed[0] == '{' {
		return g.paystackHandleEvent(trimmed, headers)
	}
	return g.paystackHandleCallback(ctx, trimmed)
}

// paystackHandleEvent verifies the JSON webhook's signature and maps the
// follows Paystack's documented webhook verification.
func (g *PaystackGateway) paystackHandleEvent(payload []byte, headers http.Header) (paygate.OrderResult, error) {
	sig := headers.Get("X-Paystack-Signature")
	if sig == "" {
		return paygate.OrderResult{}, fmt.Errorf("paystack: missing X-Paystack-Signature header")
	}
	if g.webhookHash == "" && g.secretKey == "" {
		return paygate.OrderResult{}, fmt.Errorf("paystack: webhook_hash not configured")
	}
	key := g.webhookHash
	if key == "" {
		key = g.secretKey
	}
	mac := hmac.New(sha512.New, []byte(key))
	mac.Write(payload)
	expected := hex.EncodeToString(mac.Sum(nil))
	if !hmac.Equal([]byte(expected), []byte(sig)) {
		return paygate.OrderResult{}, fmt.Errorf("paystack: webhook signature mismatch")
	}

	var event paystackWebhook
	if err := json.Unmarshal(payload, &event); err != nil {
		return paygate.OrderResult{}, fmt.Errorf("paystack: invalid webhook payload: %w", err)
	}
	status := paygate.StatusPending
	switch event.Event {
	case "charge.success":
		status = paygate.StatusSucceeded
	case "charge.failed":
		status = paygate.StatusFailed
	case "refund.processed":
		status = paygate.StatusRefunded
	}
	return paygate.OrderResult{
		OrderID:       event.Data.Reference,
		PaymentStatus: status,
		TransactionID: event.Data.ID.String(),
		RawResponse:   payload,
	}, nil
}

// paystackHandleCallback processes the form-encoded callback the browser
// POSTs to callback_url with the reference (or a ?reference=...&trxref=...
// query string) and re-verifies it against the API: success only when
// response.status is true and data.status == "success".
func (g *PaystackGateway) paystackHandleCallback(ctx context.Context, payload []byte) (paygate.OrderResult, error) {
	if g.secretKey == "" {
		return paygate.OrderResult{}, fmt.Errorf("paystack: secret_key required")
	}
	form, err := url.ParseQuery(strings.TrimSpace(string(payload)))
	if err != nil {
		return paygate.OrderResult{}, fmt.Errorf("paystack: invalid callback payload: %w", err)
	}
	reference := form.Get("reference")
	if reference == "" {
		reference = form.Get("trxref")
	}
	if reference == "" {
		return paygate.OrderResult{}, fmt.Errorf("paystack: payment reference not found")
	}

	var out struct {
		Status bool `json:"status"`
		Data   struct {
			Reference string      `json:"reference"`
			ID        json.Number `json:"id"`
			Status    string      `json:"status"`
		} `json:"data"`
	}
	if err := g.paystackCall(ctx, http.MethodGet, "/transaction/verify/"+url.PathEscape(reference), nil, &out); err != nil {
		return paygate.OrderResult{}, err
	}
	// from the verify response when present.
	txn := out.Data.ID.String()
	if txn == "" {
		txn = reference
	}
	orderID := out.Data.Reference
	if orderID == "" {
		orderID = reference
	}
	status := paygate.StatusFailed
	if out.Status && out.Data.Status == "success" {
		status = paygate.StatusSucceeded
	}
	return paygate.OrderResult{
		OrderID:       orderID,
		PaymentStatus: status,
		TransactionID: txn,
		RawResponse:   payload,
	}, nil
}

// in PaystackController — implemented per Paystack's documented API:
// POST /refund {transaction, amount (kobo; omit for a full refund)}.
func (g *PaystackGateway) Refund(ctx context.Context, order paygate.Order, amount decimal.Decimal) error {
	if g.secretKey == "" {
		return fmt.Errorf("paystack: secret_key required")
	}
	txn := order.TransactionID
	if txn == "" {
		// Transactions are initialized with reference = our order id.
		txn = order.OrderID
	}
	if txn == "" {
		return fmt.Errorf("paystack: no transaction reference known for order %s", order.OrderID)
	}
	var body struct {
		Transaction string `json:"transaction"`
		Amount      int64  `json:"amount,omitempty"`
	}
	body.Transaction = txn
	if amount.GreaterThan(decimal.Zero) {
		body.Amount = paystackKobo(amount)
	}
	var out struct {
		Status  bool   `json:"status"`
		Message string `json:"message"`
		Data    struct {
			ID     int64  `json:"id"`
			Status string `json:"status"`
		} `json:"data"`
	}
	if err := g.paystackCall(ctx, http.MethodPost, "/refund", &body, &out); err != nil {
		return err
	}
	if !out.Status {
		return fmt.Errorf("paystack: refund failed: %s", out.Message)
	}
	return nil
}

func init() {
	paygate.DefaultRegistry().Register(NewPaystack(nil))
	paygate.RegisterFactory("paystack", NewPaystack)
}
