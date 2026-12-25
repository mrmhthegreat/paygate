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

	"github.com/mrmhthegreat/paygate"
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
	webhookKey   string // answers Viva's webhook URL verification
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
//	webhook_key    — key from GET /api/messages/config/token, returned when
//	                 Viva verifies the webhook URL
//	mode           — "live" (default) or "demo"
func NewVivaWallet(settings map[string]string) paygate.PaymentGateway {
	g := &VivaWalletGateway{mode: "live"}
	if settings != nil {
		g.clientID = settings["client_id"]
		g.clientSecret = settings["client_secret"]
		g.sourceCode = settings["source_code"]
		g.webhookKey = settings["webhook_key"]
		if m := settings["mode"]; m == "demo" || m == "sandbox" {
			g.mode = "demo" // Viva's name for its sandbox
		}
	}
	return g
}

func (g *VivaWalletGateway) Name() string { return "vivawallet" }

// WebhookChallenge answers the GET request with which Viva verifies a webhook
// URL before activating it.
func (g *VivaWalletGateway) WebhookChallenge() ([]byte, bool) {
	if g.webhookKey == "" {
		return nil, false
	}
	body, err := json.Marshal(map[string]string{"Key": g.webhookKey})
	return body, err == nil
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
	return amount.Shift(2).Round(0).IntPart()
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
	resp, err := doHTTP(req)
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
func (g *VivaWalletGateway) vivaCall(ctx context.Context, method, path string, in any, out any) error {
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(b)
	}
	token, err := g.accessToken(ctx)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, method, g.bases().api+path, body)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := doHTTP(req)
	if err != nil {
		return fmt.Errorf("vivawallet: http: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode >= 400 {
		return fmt.Errorf("vivawallet: API returned %s: %s",
			resp.Status, truncate(string(respBody), 300))
	}
	if out != nil && len(respBody) > 0 {
		if err := json.Unmarshal(respBody, out); err != nil {
			return fmt.Errorf("vivawallet: decode response: %w", err)
		}
	}
	return nil
}

// CreateCheckout creates a Smart Checkout payment order and returns the
// hosted checkout URL.
//
//	POST /checkout/v2/orders
//	  amount (cents), customerTrns, customer{email, fullName, requestLang},
//	  merchantTrns = order id, sourceCode, preauth=false
//	→ { orderCode }
//
// The customer is redirected to {checkoutBase}/web/checkout?ref={orderCode}.
func (g *VivaWalletGateway) CreateCheckout(ctx context.Context, order paygate.Order) (string, error) {
	if order.Amount.LessThanOrEqual(decimal.Zero) {
		return "", fmt.Errorf("vivawallet: amount must be positive")
	}
	// Viva shows this on the checkout page and limits its length.
	desc := clip(firstNonEmpty(order.Description, "Order "+order.OrderID), 100)

	payload := map[string]any{
		"amount":       vivaAmount(order.Amount),
		"customerTrns": desc,
		"merchantTrns": order.OrderID,
		"preauth":      false,
	}
	customer := map[string]any{"requestLang": "en-GB"}
	if order.CustomerEmail != "" {
		customer["email"] = order.CustomerEmail
	}
	if order.CustomerName != "" {
		customer["fullName"] = order.CustomerName
	}
	if order.CustomerPhone != "" {
		customer["phone"] = order.CustomerPhone
	}
	payload["customer"] = customer
	if g.sourceCode != "" {
		payload["sourceCode"] = g.sourceCode
	}

	var out struct {
		OrderCode flexString `json:"orderCode"`
	}
	if err := g.vivaCall(ctx, http.MethodPost, "/checkout/v2/orders", payload, &out); err != nil {
		return "", err
	}
	if out.OrderCode == "" || out.OrderCode == "0" {
		return "", fmt.Errorf("vivawallet: order response missing orderCode")
	}
	return fmt.Sprintf("%s/web/checkout?ref=%s", g.bases().checkout, url.QueryEscape(string(out.OrderCode))), nil
}

// vivaStatus maps a Viva StatusId onto a paygate status.
//
//	F — payment successful
//	A — payment pending
//	E — error / payment failed
//	X — cancelled
//	R — refunded
func vivaStatus(statusID string) string {
	switch strings.ToUpper(statusID) {
	case "F":
		return paygate.StatusSucceeded
	case "E", "X":
		return paygate.StatusFailed
	case "R":
		return paygate.StatusRefunded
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
	type data struct{ TransactionID string }
	var event struct {
		EventTypeID int64
		EventData   data
		data        // tolerate a flat payload
	}
	// encoding/json matches names without regard to case.
	if err := json.Unmarshal(payload, &event); err != nil {
		return paygate.OrderResult{}, fmt.Errorf("vivawallet: invalid webhook payload: %w", err)
	}
	id := firstNonEmpty(event.EventData.TransactionID, event.TransactionID)
	if id == "" {
		return paygate.OrderResult{}, fmt.Errorf("vivawallet: event %d has no transaction: %w", event.EventTypeID, paygate.ErrIgnored)
	}

	var tx struct {
		StatusID     string `json:"statusId"`
		MerchantTrns string `json:"merchantTrns"` // our order id
	}
	if err := g.vivaCall(ctx, http.MethodGet,
		"/checkout/v2/transactions/"+url.PathEscape(id), nil, &tx); err != nil {
		return paygate.OrderResult{}, fmt.Errorf("vivawallet: cannot verify transaction: %w", err)
	}
	if tx.MerchantTrns == "" {
		return paygate.OrderResult{}, fmt.Errorf("vivawallet: transaction %s has no order id: %w", id, paygate.ErrIgnored)
	}
	status := vivaStatus(tx.StatusID)
	// A reversal is a finished transaction of its own.
	if event.EventTypeID == vivaEventReversal && status == paygate.StatusSucceeded {
		status = paygate.StatusRefunded
	}
	return paygate.OrderResult{
		OrderID: tx.MerchantTrns, PaymentStatus: status, TransactionID: id, RawResponse: payload,
	}, nil
}

// vivaEventReversal is the EventTypeId of "Transaction Reversal Created".
const vivaEventReversal = 1797

// Refund — this adapter does not issue Viva refunds. Refunds (full or
// partial) can be issued from the Viva.com wallet dashboard (Wallet →
// Transactions) or via the dedicated refund API once you have verified your
// wallet configuration; returning an error keeps hosts from assuming a
// refund happened.
func (g *VivaWalletGateway) Refund(ctx context.Context, order paygate.Order, amount decimal.Decimal) error {
	return refundUnsupported("vivawallet")
}

func init() {
	paygate.DefaultRegistry().Register(NewVivaWallet(nil))
	paygate.RegisterFactory("vivawallet", NewVivaWallet)
}
