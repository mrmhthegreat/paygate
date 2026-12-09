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
	"sync"
	"time"

	"github.com/shopspring/decimal"

	"github.com/paygate-go/paygate"
)

// ============================================================
// Viva Wallet (Viva.com) — Smart Checkout
//
// Flow:
//   1. OAuth2 client-credentials token (POST /connect/token)
//   2. Create payment order (POST /checkout/v2/orders) → orderCode
//   3. Redirect to {checkoutBase}/web/checkout?ref={orderCode}
//   4. Webhook event → re-fetch the transaction via
//      GET /checkout/v2/transactions/{transactionId} and trust the
//      API response, not the (unsigned) webhook payload.
//
// API reference: https://developer.viva.com (Smart Checkout, Webhooks
// for payments, Retrieve Transaction).
// ============================================================

// VivaWalletGateway implements paygate.PaymentGateway for Viva Wallet
// (Viva.com) Smart Checkout.
type VivaWalletGateway struct {
	clientID     string // Smart Checkout OAuth client id
	clientSecret string // Smart Checkout OAuth client secret
	sourceCode   string // optional payment source code configured in the wallet
	mode         string // "live" (default) or "demo"

	// token caches the OAuth2 access token across calls.
	mu     sync.Mutex
	token  string
	tokenT time.Time // token expiry
}

// NewVivaWallet constructs a VivaWalletGateway from the merchant's stored
// settings.
//
// Settings keys:
//
//	client_id      — Smart Checkout client id (Settings → API Access)
//	client_secret  — Smart Checkout client secret
//	source_code    — optional payment source code
//	mode           — "live" (default) or "demo"
func NewVivaWallet(settings map[string]string) paygate.PaymentGateway {
	g := &VivaWalletGateway{mode: "live"}
	if settings != nil {
		g.clientID = settings["client_id"]
		g.clientSecret = settings["client_secret"]
		g.sourceCode = settings["source_code"]
		if m := settings["mode"]; m == "demo" || m == "live" {
			g.mode = m
		}
	}
	return g
}

func (g *VivaWalletGateway) Name() string { return "vivawallet" }

// Fields declares the settings this gateway needs, so hosts can render
// their settings UI dynamically.
func (g *VivaWalletGateway) Fields() []paygate.Field {
	return []paygate.Field{
		{Name: "client_id", Label: "Client ID"},
		{Name: "client_secret", Label: "Client Secret", Secret: true},
		{Name: "source_code", Label: "Source Code (optional)"},
		{Name: "mode", Label: "Mode (live or demo)"},
	}
}

// vivaBases groups the per-environment API hosts.
type vivaBases struct {
	accounts string // OAuth token endpoint host
	api      string // orders + transactions API host
	checkout string // hosted checkout host
}

// Overridable for tests.
var (
	vivaLiveBases = vivaBases{
		accounts: "https://accounts.vivapayments.com",
		api:      "https://api.vivapayments.com",
		checkout: "https://www.vivapayments.com",
	}
	vivaDemoBases = vivaBases{
		accounts: "https://demo-accounts.vivapayments.com",
		api:      "https://demo-api.vivapayments.com",
		checkout: "https://demo.vivapayments.com",
	}
)

func (g *VivaWalletGateway) bases() vivaBases {
	if g.mode == "demo" {
		return vivaDemoBases
	}
	return vivaLiveBases
}

// vivaAmount converts a decimal amount to Viva's smallest unit (cents).
func vivaAmount(amount decimal.Decimal) int64 {
	cents := amount.Mul(decimal.NewFromInt(100)).Round(0)
	f, _ := cents.Float64()
	return int64(f + 0.5)
}

// accessToken returns a cached OAuth2 token, requesting a new one when
// missing or about to expire.
func (g *VivaWalletGateway) accessToken(ctx context.Context) (string, error) {
	if g.clientID == "" || g.clientSecret == "" {
		return "", fmt.Errorf("vivawallet: client_id and client_secret required")
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	// Refresh 60s before expiry to avoid clock-skew failures.
	if g.token != "" && time.Now().Before(g.tokenT.Add(-time.Minute)) {
		return g.token, nil
	}

	form := url.Values{}
	form.Set("grant_type", "client_credentials")
	form.Set("client_id", g.clientID)
	form.Set("client_secret", g.clientSecret)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost,
		g.bases().accounts+"/connect/token", strings.NewReader(form.Encode()))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := sharedHTTPClient.Do(req)
	if err != nil {
		return "", fmt.Errorf("vivawallet: token request failed: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("vivawallet: token endpoint returned %s: %s",
			resp.Status, truncate(string(body), 300))
	}
	var out struct {
		AccessToken string `json:"access_token"`
		ExpiresIn   int64  `json:"expires_in"`
	}
	if err := json.Unmarshal(body, &out); err != nil {
		return "", fmt.Errorf("vivawallet: decode token response: %w", err)
	}
	if out.AccessToken == "" {
		return "", fmt.Errorf("vivawallet: token response missing access_token")
	}
	g.token = out.AccessToken
	g.tokenT = time.Now().Add(time.Duration(out.ExpiresIn) * time.Second)
	return g.token, nil
}

// vivaCall performs one authenticated JSON call against the Viva API.
func (g *VivaWalletGateway) vivaCall(ctx context.Context, method, path string, in any, out any) ([]byte, error) {
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return nil, err
		}
		body = bytes.NewReader(b)
	}
	token, err := g.accessToken(ctx)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, method, g.bases().api+path, body)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := sharedHTTPClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("vivawallet: http: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode >= 400 {
		return nil, fmt.Errorf("vivawallet: API returned %s: %s",
			resp.Status, truncate(string(respBody), 300))
	}
	if out != nil && len(respBody) > 0 {
		if err := json.Unmarshal(respBody, out); err != nil {
			return nil, fmt.Errorf("vivawallet: decode response: %w", err)
		}
	}
	return respBody, nil
}

// CreateCheckout creates a Smart Checkout payment order and returns the
// hosted checkout URL.
//
//	POST /checkout/v2/orders
//	  amount (cents), customerTrns, customer{email, fullName, requestLang},
//	  merchantTrns = order id, sourceCode, preauth=false
//	→ { orderCode, ErrorCode, ErrorText, Success }
//
// The customer is redirected to {checkoutBase}/web/checkout?ref={orderCode}.
func (g *VivaWalletGateway) CreateCheckout(ctx context.Context, order paygate.Order) (string, error) {
	if order.Amount.LessThanOrEqual(decimal.Zero) {
		return "", fmt.Errorf("vivawallet: amount must be positive")
	}
	desc := order.Description
	if desc == "" {
		desc = "Order " + order.OrderID
	}
	// Keep customerTrns short: Viva displays it on the checkout page and
	// rejects values longer than 100 characters.
	if len(desc) > 100 {
		desc = desc[:100]
	}

	payload := map[string]any{
		"amount":       vivaAmount(order.Amount),
		"customerTrns": desc,
		"merchantTrns": order.OrderID,
		"preauth":      false,
	}
	customer := map[string]any{"requestLang": "en"}
	if order.CustomerEmail != "" {
		customer["email"] = order.CustomerEmail
	}
	if order.CustomerName != "" {
		customer["fullName"] = order.CustomerName
	}
	payload["customer"] = customer
	if g.sourceCode != "" {
		payload["sourceCode"] = g.sourceCode
	}

	var out struct {
		OrderCode int64  `json:"orderCode"`
		ErrorCode int    `json:"ErrorCode"`
		ErrorText string `json:"ErrorText"`
		Success   bool   `json:"Success"`
	}
	if _, err := g.vivaCall(ctx, http.MethodPost, "/checkout/v2/orders", payload, &out); err != nil {
		return "", err
	}
	if !out.Success || out.ErrorCode != 0 {
		return "", fmt.Errorf("vivawallet: order creation failed (code %d): %s",
			out.ErrorCode, out.ErrorText)
	}
	if out.OrderCode == 0 {
		return "", fmt.Errorf("vivawallet: order response missing orderCode")
	}
	return fmt.Sprintf("%s/web/checkout?ref=%d", g.bases().checkout, out.OrderCode), nil
}

// vivaEvent is the subset of a payment webhook event we read. Viva sends
// PascalCase field names; some integrations report camelCase, so both are
// accepted when extracting values.
type vivaEvent struct {
	OrderID       string
	TransactionID string
	StatusID      string
	EventTypeId   int64
}

// vivaPick reads a string field trying several key spellings.
func vivaPick(m map[string]any, keys ...string) string {
	for _, k := range keys {
		if v, ok := m[k]; ok {
			if s, ok := v.(string); ok {
				return s
			}
		}
	}
	return ""
}

// vivaStatus maps a Viva StatusId onto a paygate status.
//
//	F — payment successful
//	A — payment pending
//	E — error / payment failed
func vivaStatus(statusID string) string {
	switch strings.ToUpper(statusID) {
	case "F":
		return paygate.StatusSucceeded
	case "E":
		return paygate.StatusFailed
	default:
		return paygate.StatusPending
	}
}

// HandleWebhook processes a Viva payment webhook. Viva does not sign the
// classic payment webhook payload, so the adapter refuses to trust it:
// it extracts the TransactionId, re-fetches the transaction through the
// authenticated API (GET /checkout/v2/transactions/{id}) and builds the
// result from the trusted response. When verification cannot be performed
// the adapter returns an error and the host rejects the callback.
func (g *VivaWalletGateway) HandleWebhook(ctx context.Context, payload []byte, headers http.Header) (paygate.OrderResult, error) {
	if g.clientID == "" {
		return paygate.OrderResult{}, fmt.Errorf("vivawallet: client_id not configured; cannot verify webhook")
	}
	var raw map[string]any
	if err := json.Unmarshal(payload, &raw); err != nil {
		return paygate.OrderResult{}, fmt.Errorf("vivawallet: invalid webhook payload: %w", err)
	}
	event := vivaEvent{
		OrderID:       vivaPick(raw, "OrderCode", "orderCode"),
		TransactionID: vivaPick(raw, "TransactionId", "transactionId"),
		StatusID:      vivaPick(raw, "StatusId", "statusId"),
	}
	if v, ok := raw["EventTypeId"].(float64); ok {
		event.EventTypeId = int64(v)
	}

	result := paygate.OrderResult{RawResponse: payload}

	// Reversal events (EventTypeId 1797) mark the payment as refunded.
	if event.EventTypeId == 1797 {
		result.PaymentStatus = paygate.StatusRefunded
		result.OrderID = event.OrderID
		result.TransactionID = event.TransactionID
		if event.TransactionID == "" {
			return paygate.OrderResult{}, fmt.Errorf("vivawallet: reversal event missing TransactionId")
		}
		// Still confirm the order code through the API when possible.
		var tx vivaTransaction
		if _, err := g.vivaCall(ctx, http.MethodGet,
			"/checkout/v2/transactions/"+url.PathEscape(event.TransactionID), nil, &tx); err != nil {
			return paygate.OrderResult{}, fmt.Errorf("vivawallet: cannot verify reversal: %w", err)
		}
		if tx.OrderCode != "" {
			result.OrderID = tx.OrderCode
		}
		return result, nil
	}

	if event.TransactionID == "" {
		return paygate.OrderResult{}, fmt.Errorf("vivawallet: webhook event missing TransactionId; cannot verify")
	}

	// Trusted source of truth: the Retrieve Transaction API.
	var tx vivaTransaction
	if _, err := g.vivaCall(ctx, http.MethodGet,
		"/checkout/v2/transactions/"+url.PathEscape(event.TransactionID), nil, &tx); err != nil {
		return paygate.OrderResult{}, fmt.Errorf("vivawallet: cannot verify transaction: %w", err)
	}
	orderID := tx.OrderCode
	if orderID == "" {
		orderID = event.OrderID
	}
	status := vivaStatus(tx.StatusID)
	if status == "" {
		status = paygate.StatusPending
	}
	result.OrderID = orderID
	result.TransactionID = event.TransactionID
	result.PaymentStatus = status
	return result, nil
}

// vivaTransaction is the subset of the Retrieve Transaction response we
// read. Field names are lowercase in the v2 API response.
type vivaTransaction struct {
	OrderCode string `json:"orderCode"`
	StatusID  string `json:"statusId"`
	Amount    int64  `json:"amount"`
}

// Refund — this adapter does not issue Viva refunds. Refunds (full or
// partial) can be issued from the Viva.com wallet dashboard (Wallet →
// Transactions) or via the dedicated refund API once you have verified your
// wallet configuration; returning an error keeps hosts from assuming a
// refund happened.
func (g *VivaWalletGateway) Refund(ctx context.Context, order paygate.Order, amount decimal.Decimal) error {
	return fmt.Errorf("vivawallet: refunds not supported by this adapter; issue them from the Viva.com dashboard")
}

func init() {
	paygate.DefaultRegistry().Register(NewVivaWallet(nil))
	paygate.RegisterFactory("vivawallet", NewVivaWallet)
}
