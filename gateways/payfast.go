package gateways

import (
	"context"
	"crypto/hmac"
	"crypto/md5"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"

	"github.com/shopspring/decimal"

	"github.com/mrmhthegreat/paygate"
)

// ============================================================
// PayFast (South Africa)
// HTTP client only — no vendor SDK.
// ============================================================

// PayfastGateway implements paygate.PaymentGateway for PayFast.
type PayfastGateway struct {
	merchantID  string
	merchantKey string
	passphrase  string // optional, secures the signature
	mode        string // "sandbox" or "live"
}

// NewPayfast constructs a PayfastGateway from the merchant's stored settings.
//
// Settings keys:
//
//	merchant_id   — PayFast merchant ID
//	merchant_key  — PayFast merchant key
//	passphrase    — PayFast passphrase (optional, secures the signature)
//	mode          — "sandbox" or "live"
func NewPayfast(settings map[string]string) paygate.PaymentGateway {
	g := &PayfastGateway{mode: "sandbox"}
	if settings != nil {
		g.merchantID = settings["merchant_id"]
		g.merchantKey = settings["merchant_key"]
		g.passphrase = settings["passphrase"]
		if m := settings["mode"]; m != "" {
			g.mode = m
		}
	}
	return g
}

func (g *PayfastGateway) Name() string { return "payfast" }

// payfastLiveBase and payfastSandboxBase are overridable for tests.
var (
	payfastLiveBase    = "https://www.payfast.co.za"
	payfastSandboxBase = "https://sandbox.payfast.co.za"
)

// payfastBase returns the host for the configured mode.
func (g *PayfastGateway) payfastBase() string {
	if g.mode == "live" {
		return payfastLiveBase
	}
	return payfastSandboxBase
}

// payfastField is one ordered form field. PayFast signs fields in the order
// they are sent or received.
type payfastField = formField

// payfastEncode matches PHP's urlencode, which PayFast signs with.
func payfastEncode(s string) string {
	return strings.ReplaceAll(url.QueryEscape(s), "~", "%7E")
}

// payfastParamString joins fields as key=value&... in the order given, up to
// the signature. Requests leave out empty fields; notifications keep them.
func payfastParamString(fields []payfastField, keepEmpty bool) string {
	var parts []string
	for _, f := range fields {
		if f.key == "signature" {
			break
		}
		if f.value != "" || keepEmpty {
			parts = append(parts, f.key+"="+payfastEncode(strings.TrimSpace(f.value)))
		}
	}
	return strings.Join(parts, "&")
}

// payfastSignature returns md5(params[&passphrase=...]).
func payfastSignature(params, passphrase string) string {
	if passphrase != "" {
		params += "&passphrase=" + payfastEncode(strings.TrimSpace(passphrase))
	}
	sum := md5.Sum([]byte(params))
	return hex.EncodeToString(sum[:])
}

// payfastParseForm parses a form-encoded callback body preserving field order
func payfastParseForm(payload []byte) []payfastField {
	var fields []payfastField
	for _, pair := range strings.Split(string(payload), "&") {
		if pair == "" {
			continue
		}
		kv := strings.SplitN(pair, "=", 2)
		key, err := url.QueryUnescape(kv[0])
		if err != nil {
			key = kv[0]
		}
		value := ""
		if len(kv) == 2 {
			if value, err = url.QueryUnescape(kv[1]); err != nil {
				value = kv[1]
			}
		}
		fields = append(fields, payfastField{key: key, value: value})
	}
	return fields
}

// CreateCheckout builds the signed form for {host}/eng/process. PayFast takes
// a browser POST, so the result is a self-submitting page; send it with
// paygate.Redirect.
func (g *PayfastGateway) CreateCheckout(ctx context.Context, order paygate.Order) (string, error) {
	if g.merchantID == "" || g.merchantKey == "" {
		return "", fmt.Errorf("payfast: merchant_id and merchant_key required")
	}
	if order.Amount.LessThanOrEqual(decimal.Zero) {
		return "", fmt.Errorf("payfast: amount must be positive")
	}
	if order.Currency != "" && !strings.EqualFold(order.Currency, "ZAR") {
		return "", fmt.Errorf("payfast: only ZAR is supported, not %s", order.Currency)
	}
	returnURL := firstNonEmpty(order.RedirectURL, order.WebhookURL)

	var fields []payfastField
	for _, f := range []payfastField{ // the order is part of the signature
		{"merchant_id", g.merchantID},
		{"merchant_key", g.merchantKey},
		{"return_url", returnURL},
		{"cancel_url", returnURL},
		{"notify_url", order.WebhookURL},
		{"name_first", clip(order.CustomerName, 100)},
		{"email_address", order.CustomerEmail},
		{"m_payment_id", order.OrderID},
		{"amount", order.Amount.StringFixed(2)},
		{"item_name", clip(firstNonEmpty(order.Description, "Order "+order.OrderID), 100)},
	} {
		if f.value = strings.TrimSpace(f.value); f.value != "" {
			fields = append(fields, f)
		}
	}
	signature := payfastSignature(payfastParamString(fields, false), g.passphrase)
	fields = append(fields, payfastField{"signature", signature})
	return postForm(g.payfastBase()+"/eng/process", fields), nil
}

// payfastValidate asks PayFast whether it sent a notification.
func (g *PayfastGateway) payfastValidate(ctx context.Context, params string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost,
		g.payfastBase()+"/eng/query/validate", strings.NewReader(params))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := doHTTP(req)
	if err != nil {
		return fmt.Errorf("payfast: http: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<10))
	if resp.StatusCode >= 400 || strings.TrimSpace(string(body)) != "VALID" {
		return fmt.Errorf("payfast: ITN not confirmed by PayFast (%s)", resp.Status)
	}
	return nil
}

// HandleWebhook verifies the PayFast ITN (Instant Transaction Notification)
// signature by recomputing the md5 over the received fields, then has PayFast
// confirm it. The second step matters: without a passphrase the signature
// contains no secret, so anyone could compute it. payment_status COMPLETE → succeeded, CANCELLED /
// FAILED → failed, anything else stays pending.
func (g *PayfastGateway) HandleWebhook(ctx context.Context, payload []byte, headers http.Header) (paygate.OrderResult, error) {
	if g.merchantID == "" || g.merchantKey == "" {
		return paygate.OrderResult{}, fmt.Errorf("payfast: merchant_id and merchant_key required")
	}
	fields := payfastParseForm(payload)
	if len(fields) == 0 {
		return paygate.OrderResult{}, fmt.Errorf("payfast: empty callback payload")
	}

	form := map[string]string{}
	signature := ""
	for _, f := range fields {
		form[f.key] = f.value
		if f.key == "signature" {
			signature = f.value
		}
	}
	if signature == "" {
		return paygate.OrderResult{}, fmt.Errorf("payfast: missing signature in callback")
	}
	params := payfastParamString(fields, true)
	if !hmac.Equal([]byte(payfastSignature(params, g.passphrase)), []byte(signature)) {
		return paygate.OrderResult{}, fmt.Errorf("payfast: ITN signature mismatch")
	}
	if form["merchant_id"] != g.merchantID {
		return paygate.OrderResult{}, fmt.Errorf("payfast: ITN is for another merchant")
	}
	if err := g.payfastValidate(ctx, params); err != nil {
		return paygate.OrderResult{}, err
	}

	orderID := form["m_payment_id"]
	if orderID == "" {
		return paygate.OrderResult{}, fmt.Errorf("payfast: m_payment_id missing in callback")
	}

	status := paygate.StatusPending
	switch form["payment_status"] {
	case "COMPLETE":
		status = paygate.StatusSucceeded
	case "CANCELLED", "FAILED":
		status = paygate.StatusFailed
	}

	return paygate.OrderResult{
		OrderID:       orderID,
		PaymentStatus: status,
		TransactionID: form["pf_payment_id"],
		RawResponse:   payload,
	}, nil
}

// Refund is not implemented: refunds are made from the PayFast dashboard.
func (g *PayfastGateway) Refund(ctx context.Context, order paygate.Order, amount decimal.Decimal) error {
	return refundUnsupported("payfast")
}

func init() {
	paygate.DefaultRegistry().Register(NewPayfast(nil))
	paygate.RegisterFactory("payfast", NewPayfast)
}
