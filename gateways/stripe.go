package gateways

import (
	"context"
	"crypto/hmac"
	"encoding/hex"
	"encoding/json"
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
// Stripe
// direct REST calls to https://api.stripe.com/v1 (form-encoded,
//             bearer-auth) — no SDK dependency needed for the 3 calls used.
// ============================================================

// StripeGateway implements paygate.PaymentGateway for Stripe.
type StripeGateway struct {
	secretKey     string // sk_live_... or sk_test_...
	webhookSecret string // whsec_... — signs the Stripe-Signature header
}

// NewStripe constructs a StripeGateway from the merchant's stored settings.
//
// Settings keys:
//
//	secret_key        — Stripe secret key
//	webhook_secret    — Stripe webhook signing secret
func NewStripe(settings map[string]string) paygate.PaymentGateway {
	g := &StripeGateway{}
	if settings != nil {
		g.secretKey = settings["secret_key"]
		g.webhookSecret = settings["webhook_secret"]
	}
	return g
}

func (g *StripeGateway) Name() string { return "stripe" }

// stripeAPIBase is overridable for tests.
var stripeAPIBase = "https://api.stripe.com"

// stripeZeroDecimalCurrencies is Stripe's own list, which differs from ISO
// 4217: ISK and UGX are charged as if they had two decimals.
var stripeZeroDecimalCurrencies = map[string]bool{
	"BIF": true, "CLP": true, "DJF": true, "GNF": true, "JPY": true, "KMF": true,
	"KRW": true, "MGA": true, "PYG": true, "RWF": true, "VND": true, "VUV": true,
	"XAF": true, "XOF": true, "XPF": true,
}

var stripeThreeDecimalCurrencies = map[string]bool{
	"BHD": true, "JOD": true, "KWD": true, "OMR": true, "TND": true,
}

// stripeAmount converts a decimal amount to Stripe's smallest-unit integer.
func stripeAmount(amount decimal.Decimal, currency string) int64 {
	switch c := strings.ToUpper(currency); {
	case stripeZeroDecimalCurrencies[c]:
		return amount.Round(0).IntPart()
	case stripeThreeDecimalCurrencies[c]:
		// Stripe requires the last digit to be 0.
		return amount.Round(2).Shift(3).IntPart()
	}
	return amount.Shift(2).Round(0).IntPart()
}

// CreateCheckout initiates a Stripe Checkout Session and returns its hosted
//
//	POST /v1/checkout/sessions
//	  mode=payment
//	  success_url / cancel_url
//	  line_items[0][price_data][currency]
//	  line_items[0][price_data][unit_amount]
//	  line_items[0][price_data][product_data][name]
//	  line_items[0][quantity]=1
//	  client_reference_id=order.OrderID
//	  customer_email=order.CustomerEmail
//	  metadata[order_id]=order.OrderID
func (g *StripeGateway) CreateCheckout(ctx context.Context, order paygate.Order) (string, error) {
	if g.secretKey == "" {
		return "", fmt.Errorf("stripe: secret_key not configured")
	}
	if order.Amount.LessThanOrEqual(decimal.Zero) {
		return "", fmt.Errorf("stripe: amount must be positive")
	}
	if order.Currency == "" {
		return "", fmt.Errorf("stripe: currency required")
	}
	successURL := order.RedirectURL
	if successURL == "" {
		successURL = order.WebhookURL
	}
	cancelURL := successURL

	form := url.Values{}
	form.Set("mode", "payment")
	form.Set("success_url", successURL)
	form.Set("cancel_url", cancelURL)
	form.Set("client_reference_id", order.OrderID)
	if order.CustomerEmail != "" {
		form.Set("customer_email", order.CustomerEmail)
	}
	form.Set("metadata[order_id]", order.OrderID)
	// Also on the payment itself, so that payment and refund events (which do
	// not mention the session) can be matched to the order.
	form.Set("payment_intent_data[metadata][order_id]", order.OrderID)
	form.Set("line_items[0][quantity]", "1")
	form.Set("line_items[0][price_data][currency]", strings.ToLower(order.Currency))
	form.Set("line_items[0][price_data][unit_amount]", strconv.FormatInt(stripeAmount(order.Amount, order.Currency), 10))
	form.Set("line_items[0][price_data][product_data][name]",
		firstNonEmpty(order.Description, "Order "+order.OrderID))

	var out struct {
		ID    string `json:"id"`
		URL   string `json:"url"`
		Error *struct {
			Message string `json:"message"`
		} `json:"error"`
	}
	if err := stripeCall(ctx, http.MethodPost, "/v1/checkout/sessions", g.secretKey, form, &out); err != nil {
		return "", err
	}
	if out.Error != nil {
		return "", fmt.Errorf("stripe: %s", out.Error.Message)
	}
	if out.URL == "" {
		return "", fmt.Errorf("stripe: checkout session returned no URL")
	}
	return out.URL, nil
}

// stripeEvent is the subset of the webhook event we read.
type stripeEvent struct {
	ID   string          `json:"id"`
	Type string          `json:"type"`
	Data json.RawMessage `json:"data"`
}

// stripeEventObject is event.Data.Object.
type stripeEventObject struct {
	ID                string `json:"id"`
	Object            string `json:"object"`
	PaymentStatus     string `json:"payment_status"`
	ClientReferenceID string `json:"client_reference_id"`
	PaymentIntent     string `json:"payment_intent"`
	Status            string `json:"status"`
	Metadata          struct {
		OrderID string `json:"order_id"`
	} `json:"metadata"`
}

// HandleWebhook verifies the Stripe-Signature header (t=...,v1=... HMAC scheme
// from https://stripe.com/docs/webhooks/signature) and normalizes the event.
func (g *StripeGateway) HandleWebhook(ctx context.Context, payload []byte, headers http.Header) (paygate.OrderResult, error) {
	sig := headers.Get("Stripe-Signature")
	if sig == "" {
		return paygate.OrderResult{}, fmt.Errorf("stripe: missing Stripe-Signature header")
	}
	if g.webhookSecret == "" {
		return paygate.OrderResult{}, fmt.Errorf("stripe: webhook_secret not configured")
	}
	if err := verifyStripeSignature(payload, sig, g.webhookSecret); err != nil {
		return paygate.OrderResult{}, err
	}

	var event stripeEvent
	if err := json.Unmarshal(payload, &event); err != nil {
		return paygate.OrderResult{}, fmt.Errorf("stripe: invalid webhook payload: %w", err)
	}
	var obj stripeEventObject
	if len(event.Data) > 0 {
		var wrapper struct {
			Object stripeEventObject `json:"object"`
		}
		if err := json.Unmarshal(event.Data, &wrapper); err == nil {
			obj = wrapper.Object
		}
	}

	orderID := obj.ClientReferenceID
	if orderID == "" {
		orderID = obj.Metadata.OrderID
	}

	transactionID := obj.PaymentIntent
	if transactionID == "" && obj.Object == "payment_intent" {
		transactionID = obj.ID
	}

	status := paygate.StatusPending
	switch event.Type {
	case "checkout.session.completed":
		// Bank debits and vouchers complete the session before the money
		// arrives; async_payment_succeeded follows.
		if obj.PaymentStatus != "unpaid" {
			status = paygate.StatusSucceeded
		}
	case "checkout.session.async_payment_succeeded", "payment_intent.succeeded":
		status = paygate.StatusSucceeded
	case "payment_intent.payment_failed", "checkout.session.expired",
		"checkout.session.async_payment_failed":
		status = paygate.StatusFailed
	case "charge.refunded":
		status = paygate.StatusRefunded
	case "refund.created", "refund.updated", "charge.refund.updated":
		if obj.Status == "succeeded" {
			status = paygate.StatusRefunded
		}
	}
	if orderID == "" && transactionID == "" {
		return paygate.OrderResult{}, fmt.Errorf("stripe: %s has no order id: %w", event.Type, paygate.ErrIgnored)
	}

	return paygate.OrderResult{
		OrderID:       orderID,
		PaymentStatus: status,
		TransactionID: transactionID,
		RawResponse:   payload,
	}, nil
}

func (g *StripeGateway) Refund(ctx context.Context, order paygate.Order, amount decimal.Decimal) error {
	if g.secretKey == "" {
		return fmt.Errorf("stripe: secret_key not configured")
	}
	intent := order.TransactionID
	if intent == "" {
		// Fall back to looking the intent up from the session by order id.
		intent = g.paymentIntentForOrder(ctx, order.OrderID)
	}
	if intent == "" {
		return fmt.Errorf("stripe: no payment_intent known for order %s", order.OrderID)
	}
	form := url.Values{}
	form.Set("payment_intent", intent)
	if amount.GreaterThan(decimal.Zero) {
		form.Set("amount", strconv.FormatInt(stripeAmount(amount, order.Currency), 10))
	}
	var out struct {
		ID    string `json:"id"`
		Error *struct {
			Message string `json:"message"`
		} `json:"error"`
	}
	if err := stripeCall(ctx, http.MethodPost, "/v1/refunds", g.secretKey, form, &out); err != nil {
		return err
	}
	if out.Error != nil {
		return fmt.Errorf("stripe: refund failed: %s", out.Error.Message)
	}
	return nil
}

// paymentIntentForOrder resolves the payment intent of the checkout session
// created for an order (used when Refund is called without a stored txn id).
func (g *StripeGateway) paymentIntentForOrder(ctx context.Context, orderID string) string {
	if orderID == "" {
		return ""
	}
	var list struct {
		Data []struct {
			ClientReferenceID string `json:"client_reference_id"`
			PaymentIntent     string `json:"payment_intent"`
		} `json:"data"`
	}
	form := url.Values{}
	form.Set("limit", "100")
	if err := stripeCall(ctx, http.MethodGet, "/v1/checkout/sessions?"+form.Encode(), g.secretKey, nil, &list); err != nil {
		return ""
	}
	for _, s := range list.Data {
		if s.ClientReferenceID == orderID {
			return s.PaymentIntent
		}
	}
	return ""
}

// stripeCall performs one authenticated Stripe REST call. body==nil → GET
// with the query in the path; otherwise form-encoded POST.
func stripeCall(ctx context.Context, method, path, key string, form url.Values, out any) error {
	var body io.Reader
	reqURL := stripeAPIBase + path
	if form != nil && method == http.MethodPost {
		body = strings.NewReader(form.Encode())
	}
	req, err := http.NewRequestWithContext(ctx, method, reqURL, body)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+key)
	if form != nil && method == http.MethodPost {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	resp, err := doHTTP(req)
	if err != nil {
		return fmt.Errorf("stripe: http: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode >= 400 {
		return fmt.Errorf("stripe: API returned %s: %s", resp.Status, truncate(string(respBody), 300))
	}
	if out != nil {
		if err := json.Unmarshal(respBody, out); err != nil {
			return fmt.Errorf("stripe: decode response: %w", err)
		}
	}
	return nil
}

// verifyStripeSignature validates the Stripe-Signature header: one of the v1
// values must equal HMAC-SHA256(secret, "{t}.{body}"). There are several
// while a signing secret is being rolled.
func verifyStripeSignature(payload []byte, header, secret string) error {
	var timestamp string
	var signatures []string
	for _, part := range strings.Split(header, ",") {
		kv := strings.SplitN(strings.TrimSpace(part), "=", 2)
		if len(kv) != 2 {
			continue
		}
		switch kv[0] {
		case "t":
			timestamp = kv[1]
		case "v1":
			signatures = append(signatures, kv[1])
		}
	}
	ts, err := strconv.ParseInt(timestamp, 10, 64)
	if err != nil || len(signatures) == 0 {
		return fmt.Errorf("stripe: malformed Stripe-Signature header")
	}
	expected := hex.EncodeToString(hmacSHA256(secret, timestamp+"."+string(payload)))
	matched := false
	for _, sig := range signatures {
		if hmac.Equal([]byte(expected), []byte(sig)) {
			matched = true
		}
	}
	if !matched {
		return fmt.Errorf("stripe: webhook signature mismatch")
	}
	// Replay protection.
	if nowFunc().Sub(time.Unix(ts, 0)) > 5*time.Minute {
		return fmt.Errorf("stripe: webhook timestamp too old")
	}
	return nil
}

func init() {
	paygate.DefaultRegistry().Register(NewStripe(nil))
	paygate.RegisterFactory("stripe", NewStripe)
}
