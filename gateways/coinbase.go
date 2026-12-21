package gateways

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/shopspring/decimal"

	"github.com/mrmhthegreat/paygate"
)

// ============================================================
// Coinbase — Coinbase Business Checkouts API
//
// Crypto checkouts via the Coinbase Developer Platform (CDP):
//
//   1. Create a CDP API key (key name + private key). EC keys come as PEM
//      (ES256); Ed25519 keys as base64 (EdDSA).
//   2. Every REST call is authorized with a short-lived JWT signed by that
//      key: header {typ, alg, kid, nonce}, claims {sub, iss:"cdp",
//      aud:["cdp_service"], nbf, exp (+120s), uri "METHOD host/path"}.
//   3. POST /api/v1/checkouts {amount, currency, network, metadata,
//      successRedirectUrl, failRedirectUrl} → {id, url, status}; redirect
//      the customer to `url`.
//   4. Webhooks (X-Webhook-Signature: t=...,v0=...,h=...,v1=...) are
//      HMAC-SHA256-verified with the subscription's secret.
//   5. POST /api/v1/checkouts/{id}/refund issues full/partial refunds.
//
// The classic Coinbase Commerce Charges API (api.commerce.coinbase.com)
// was shut down on 2026-03-31; this adapter targets its replacement.
//
// API reference: https://docs.cdp.coinbase.com/coinbase-business/checkout-apis
// (Overview, Webhooks, Migrate from Commerce, Refund Checkout).
// ============================================================

// CoinbaseGateway implements paygate.PaymentGateway for Coinbase Business
// checkouts.
type CoinbaseGateway struct {
	apiKeyID      string // CDP API key name, e.g. "organizations/{org}/apiKeys/{id}"
	apiKeySecret  string // PEM (EC, ES256) or base64 (Ed25519, EdDSA) private key
	webhookSecret string
	mode          string // "live" (default) or "sandbox"
	network       string // payment network, defaults to "base"
}

// NewCoinbase constructs a CoinbaseGateway from the merchant's stored
// settings.
//
// Settings keys:
//
//	api_key        — CDP API key name (the key's id, not the PEM itself)
//	api_secret     — the key's private key: "-----BEGIN EC PRIVATE KEY-----"
//	                 PEM or base64 Ed25519 key
//	webhook_secret — secret from the webhook subscription response
//	mode           — "live" (default) or "sandbox"
//	network        — payment network (default "base")
func NewCoinbase(settings map[string]string) paygate.PaymentGateway {
	g := &CoinbaseGateway{mode: "live", network: "base"}
	if settings != nil {
		g.apiKeyID = settings["api_key"]
		g.apiKeySecret = settings["api_secret"]
		g.webhookSecret = settings["webhook_secret"]
		g.network = settings["network"]
		if m := settings["mode"]; m == "sandbox" || m == "live" {
			g.mode = m
		}
	}
	if g.network == "" {
		g.network = "base"
	}
	return g
}

func (g *CoinbaseGateway) Name() string { return "coinbase" }

// coinbaseAPIHost is the REST host (sandbox adds a path prefix).
var coinbaseAPIHost = "https://business.coinbase.com"

// apiBase returns the REST base URL for the configured mode.
func (g *CoinbaseGateway) apiBase() string {
	if g.mode == "sandbox" {
		return coinbaseAPIHost + "/sandbox"
	}
	return coinbaseAPIHost
}

// ----- CDP JWT -----

// coinbaseSigner holds the parsed private key.
type coinbaseSigner struct {
	alg   string // "ES256" or "EdDSA"
	ecKey *ecdsa.PrivateKey
	edKey ed25519.PrivateKey
}

// newCoinbaseSigner parses the CDP private key: PEM-encoded EC keys
// (SEC1 "EC PRIVATE KEY" or PKCS#8 "PRIVATE KEY") or base64-encoded
// Ed25519 keys (64-byte private key or 32-byte seed).
func newCoinbaseSigner(secret string) (*coinbaseSigner, error) {
	trimmed := strings.TrimSpace(secret)
	if trimmed == "" {
		return nil, fmt.Errorf("coinbase: api_secret (private key) required")
	}
	if strings.HasPrefix(trimmed, "-----BEGIN") {
		block, _ := pem.Decode([]byte(trimmed))
		if block == nil {
			return nil, fmt.Errorf("coinbase: api_secret is not a valid PEM block")
		}
		if key, err := x509.ParseECPrivateKey(block.Bytes); err == nil {
			return &coinbaseSigner{alg: "ES256", ecKey: key}, nil
		}
		if key, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
			switch k := key.(type) {
			case *ecdsa.PrivateKey:
				return &coinbaseSigner{alg: "ES256", ecKey: k}, nil
			case ed25519.PrivateKey:
				return &coinbaseSigner{alg: "EdDSA", edKey: k}, nil
			}
			return nil, fmt.Errorf("coinbase: unsupported PEM key type %T", key)
		}
		return nil, fmt.Errorf("coinbase: api_secret PEM could not be parsed as EC or Ed25519 key")
	}
	// Base64 (standard or URL-safe, with or without padding) Ed25519 key.
	raw, err := base64.StdEncoding.DecodeString(trimmed)
	if err != nil {
		raw, err = base64.URLEncoding.DecodeString(trimmed)
	}
	if err != nil {
		// Try without padding.
		raw, err = base64.RawStdEncoding.DecodeString(trimmed)
	}
	if err != nil {
		raw, err = base64.RawURLEncoding.DecodeString(trimmed)
	}
	if err != nil {
		return nil, fmt.Errorf("coinbase: api_secret is neither PEM nor base64")
	}
	switch len(raw) {
	case 64:
		return &coinbaseSigner{alg: "EdDSA", edKey: ed25519.PrivateKey(raw)}, nil
	case 32:
		return &coinbaseSigner{alg: "EdDSA", edKey: ed25519.NewKeyFromSeed(raw)}, nil
	default:
		return nil, fmt.Errorf("coinbase: base64 key must be 32 or 64 bytes, got %d", len(raw))
	}
}

// b64url encodes b as unpadded base64url (JWT alphabet).
func b64url(b []byte) string {
	return base64.RawURLEncoding.EncodeToString(b)
}

// sign produces the JWS signature over signingInput with the key's
// algorithm. ES256 signatures are the fixed-size r||s form (64 bytes for
// P-256), per RFC 7518.
func (s *coinbaseSigner) sign(signingInput []byte) ([]byte, error) {
	digest := sha256.Sum256(signingInput)
	if s.alg == "EdDSA" {
		return ed25519.Sign(s.edKey, signingInput), nil
	}
	r, ss, err := ecdsa.Sign(rand.Reader, s.ecKey, digest[:])
	if err != nil {
		return nil, err
	}
	size := (s.ecKey.Curve.Params().BitSize + 7) / 8
	sig := make([]byte, 2*size)
	r.FillBytes(sig[:size])
	ss.FillBytes(sig[size:])
	return sig, nil
}

// buildCoinbaseJWT creates the CDP JWT for one REST call:
//
//	header  {typ:"JWT", alg, kid: keyName, nonce: 16 hex chars}
//	claims  {sub: keyName, iss:"cdp", aud:["cdp_service"], nbf, exp: nbf+120s,
//	         uri: "METHOD host path"}
func (g *CoinbaseGateway) buildCoinbaseJWT(method, host, path string) (string, error) {
	signer, err := newCoinbaseSigner(g.apiKeySecret)
	if err != nil {
		return "", err
	}
	if g.apiKeyID == "" {
		return "", fmt.Errorf("coinbase: api_key (key name) required")
	}

	nonce := make([]byte, 8)
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	now := time.Now()
	header := map[string]any{
		"typ":   "JWT",
		"alg":   signer.alg,
		"kid":   g.apiKeyID,
		"nonce": hex.EncodeToString(nonce),
	}
	claims := map[string]any{
		"sub": g.apiKeyID,
		"iss": "cdp",
		"aud": []string{"cdp_service"},
		"nbf": now.Unix(),
		"exp": now.Add(120 * time.Second).Unix(),
		"uri": strings.ToUpper(method) + " " + host + path,
	}
	headerJSON, err := json.Marshal(header)
	if err != nil {
		return "", err
	}
	claimsJSON, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	signingInput := b64url(headerJSON) + "." + b64url(claimsJSON)
	sig, err := signer.sign([]byte(signingInput))
	if err != nil {
		return "", err
	}
	return signingInput + "." + b64url(sig), nil
}

// coinbaseCall performs one authenticated JSON call. The JWT's uri claim
// must match method+host+path exactly, so the path is passed unescaped.
// When idempotencyKey is non-empty the X-Idempotency-Key header is set.
func (g *CoinbaseGateway) coinbaseCall(ctx context.Context, method, path, idempotencyKey string, in any, out any) error {
	// Host without scheme, as used in the uri claim. In sandbox mode it
	// includes the /sandbox prefix, because the claim must match the full path.
	host := strings.TrimPrefix(strings.TrimPrefix(g.apiBase(), "https://"), "http://")
	token, err := g.buildCoinbaseJWT(method, host, path)
	if err != nil {
		return err
	}

	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, g.apiBase()+path, body)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	if idempotencyKey != "" {
		req.Header.Set("X-Idempotency-Key", idempotencyKey)
	}
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := doHTTP(req)
	if err != nil {
		return fmt.Errorf("coinbase: http: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode >= 400 {
		return fmt.Errorf("coinbase: API returned %s: %s", resp.Status, truncate(string(respBody), 300))
	}
	if out != nil && len(respBody) > 0 {
		if err := json.Unmarshal(respBody, out); err != nil {
			return fmt.Errorf("coinbase: decode response: %w", err)
		}
	}
	return nil
}

// coinbaseIdempotencyKey derives a UUID from the order, so that creating the
// same checkout again returns the first one. The API requires a v4 UUID.
func coinbaseIdempotencyKey(order paygate.Order) string {
	b := sha256.Sum256([]byte(order.OrderID + "|" + order.Amount.String() + "|" + order.Currency))
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

// coinbaseAmount renders a decimal as the API's amount string (2 decimals).
func coinbaseAmount(amount decimal.Decimal) string {
	return amount.Round(2).String()
}

// CreateCheckout creates a checkout and returns its payment URL.
//
//	POST /api/v1/checkouts
//	  {amount, currency, network, description, metadata,
//	   successRedirectUrl, failRedirectUrl}
//	→ {id, url, status, ...}
//
// The Checkouts API currently settles in USDC on the chosen network
// (default "base"); pass orders priced in USDC, or a fiat currency enabled
// for your account. The order id travels in metadata and comes back in
// every webhook event.
func (g *CoinbaseGateway) CreateCheckout(ctx context.Context, order paygate.Order) (string, error) {
	if order.Amount.LessThanOrEqual(decimal.Zero) {
		return "", fmt.Errorf("coinbase: amount must be positive (minimum 0.01)")
	}
	desc := order.Description
	if desc == "" {
		desc = "Order " + order.OrderID
	}
	successURL := order.RedirectURL
	if successURL == "" {
		successURL = order.WebhookURL
	}
	failURL := successURL

	payload := map[string]any{
		"amount":             coinbaseAmount(order.Amount),
		"currency":           order.Currency,
		"network":            g.network,
		"description":        desc,
		"metadata":           map[string]string{"order_id": order.OrderID},
		"successRedirectUrl": successURL,
		"failRedirectUrl":    failURL,
	}
	var out struct {
		ID     string `json:"id"`
		URL    string `json:"url"`
		Status string `json:"status"`
	}
	if err := g.coinbaseCall(ctx, http.MethodPost, "/api/v1/checkouts", coinbaseIdempotencyKey(order), payload, &out); err != nil {
		return "", err
	}
	if out.URL == "" {
		return "", fmt.Errorf("coinbase: checkout response missing url")
	}
	return out.URL, nil
}

// ----- webhooks -----

// coinbaseWebhookEvent is the subset of a checkout event we read. The
// payload is the checkout object itself plus `eventType` and `metadata`.
type coinbaseWebhookEvent struct {
	ID              string `json:"id"`
	EventType       string `json:"eventType"`
	Status          string `json:"status"`
	TransactionHash string `json:"transactionHash"`
	Metadata        struct {
		OrderID  string `json:"order_id"`
		OrderID2 string `json:"orderId"`
	} `json:"metadata"`
}

// verifyCoinbaseWebhookSignature validates the X-Webhook-Signature header:
//
//	t=1728394718,v0=9f8e...,h=content-type x-event-id x-event-type,v1=a1b2...
//
// v0 = HMAC-SHA256(secret, "{t}.{body}") and is the recommended check;
// v1 = HMAC-SHA256(secret, "{t}.{h}.{headerValues}.{body}") additionally
// binds the listed headers. The timestamp must be within maxAge.
func verifyCoinbaseWebhookSignature(payload []byte, header, secret string, headers http.Header, maxAge time.Duration) error {
	if header == "" {
		return fmt.Errorf("coinbase: missing X-Webhook-Signature header")
	}
	if secret == "" {
		return fmt.Errorf("coinbase: webhook_secret not configured")
	}
	var t, v0, h, v1 string
	for _, part := range strings.Split(header, ",") {
		kv := strings.SplitN(strings.TrimSpace(part), "=", 2)
		if len(kv) != 2 {
			continue
		}
		switch kv[0] {
		case "t":
			t = kv[1]
		case "v0":
			v0 = kv[1]
		case "h":
			h = kv[1]
		case "v1":
			v1 = kv[1]
		}
	}
	if t == "" || (v0 == "" && v1 == "") {
		return fmt.Errorf("coinbase: malformed X-Webhook-Signature header")
	}

	// Replay protection.
	ts, err := strconv.ParseInt(t, 10, 64)
	if err != nil {
		return fmt.Errorf("coinbase: invalid webhook timestamp")
	}
	if age := time.Since(time.Unix(ts, 0)); age > maxAge || age < -maxAge {
		return fmt.Errorf("coinbase: webhook timestamp outside allowed window")
	}

	mac := func(msg string) string {
		m := hmac.New(sha256.New, []byte(secret))
		m.Write([]byte(msg))
		return hex.EncodeToString(m.Sum(nil))
	}

	if v0 != "" {
		expected := mac(t + "." + string(payload))
		if hmac.Equal([]byte(expected), []byte(v0)) {
			return nil
		}
		// Fall through to v1 when v0 is present but does not match (the
		// provider may omit it in some deliveries).
	}
	if v1 != "" && h != "" {
		names := strings.Fields(h)
		values := make([]string, 0, len(names))
		for _, name := range names {
			v := headers.Get(name)
			if v == "" {
				v = headers.Get(strings.ToLower(name))
			}
			values = append(values, v)
		}
		signed := t + "." + h + "." + strings.Join(values, ".") + "." + string(payload)
		expected := mac(signed)
		if hmac.Equal([]byte(expected), []byte(v1)) {
			return nil
		}
	}
	return fmt.Errorf("coinbase: webhook signature mismatch")
}

// HandleWebhook verifies the X-Webhook-Signature header and normalizes the
// checkout event. Event types:
//
//	checkout.payment.success → succeeded
//	checkout.payment.failed   → failed
//	checkout.payment.expired  → failed
//	checkout.refund.success   → refunded
//	checkout.refund.failed    → succeeded (the payment still stands)
func (g *CoinbaseGateway) HandleWebhook(ctx context.Context, payload []byte, headers http.Header) (paygate.OrderResult, error) {
	sigHeader := headers.Get("X-Webhook-Signature")
	if sigHeader == "" {
		// Deprecated but still sent with identical values.
		sigHeader = headers.Get("X-Hook0-Signature")
	}
	if err := verifyCoinbaseWebhookSignature(payload, sigHeader, g.webhookSecret, headers, 5*time.Minute); err != nil {
		return paygate.OrderResult{}, err
	}

	var event coinbaseWebhookEvent
	if err := json.Unmarshal(payload, &event); err != nil {
		return paygate.OrderResult{}, fmt.Errorf("coinbase: invalid webhook payload: %w", err)
	}
	orderID := event.Metadata.OrderID
	if orderID == "" {
		orderID = event.Metadata.OrderID2
	}

	status := paygate.StatusPending
	switch event.EventType {
	case "checkout.payment.success":
		status = paygate.StatusSucceeded
	case "checkout.payment.failed", "checkout.payment.expired":
		status = paygate.StatusFailed
	case "checkout.refund.success":
		status = paygate.StatusRefunded
	case "checkout.refund.failed":
		// The refund failed, so the payment still stands.
		status = paygate.StatusSucceeded
	default:
		// Unknown event type: fall back to the checkout status field.
		switch event.Status {
		case "COMPLETED":
			status = paygate.StatusSucceeded
		case "REFUNDED", "PARTIALLY_REFUNDED":
			status = paygate.StatusRefunded
		case "FAILED", "EXPIRED", "DEACTIVATED":
			status = paygate.StatusFailed
		}
	}

	return paygate.OrderResult{
		OrderID:       orderID,
		PaymentStatus: status,
		TransactionID: event.ID,
		RawResponse:   payload,
	}, nil
}

// Refund issues a full or partial refund for a completed checkout.
//
//	POST /api/v1/checkouts/{id}/refund
//	  {amount, currency, reason}
//
// Only COMPLETED or PARTIALLY_REFUNDED checkouts can be refunded, and the
// amount must be at least 0.01 in the checkout currency. order.TransactionID
// must carry the checkout id (stored from the webhook/checkout response).
func (g *CoinbaseGateway) Refund(ctx context.Context, order paygate.Order, amount decimal.Decimal) error {
	checkoutID := order.TransactionID
	if checkoutID == "" {
		return fmt.Errorf("coinbase: no checkout id known for order %s", order.OrderID)
	}
	if amount.LessThanOrEqual(decimal.Zero) {
		return fmt.Errorf("coinbase: refund amount must be positive (minimum 0.01)")
	}
	reason := clip("Refund for order "+order.OrderID, 500)
	payload := map[string]any{
		"amount":   coinbaseAmount(amount),
		"currency": order.Currency,
		"reason":   reason,
	}
	var out struct {
		Refund struct {
			ID     string `json:"id"`
			Status string `json:"status"`
		} `json:"refund"`
	}
	if err := g.coinbaseCall(ctx, http.MethodPost, "/api/v1/checkouts/"+url.PathEscape(checkoutID)+"/refund", "", payload, &out); err != nil {
		return err
	}
	if out.Refund.ID == "" {
		return fmt.Errorf("coinbase: refund response missing refund id")
	}
	return nil
}

func init() {
	paygate.DefaultRegistry().Register(NewCoinbase(nil))
	paygate.RegisterFactory("coinbase", NewCoinbase)
}
