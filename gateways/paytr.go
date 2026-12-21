package gateways

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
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
// PayTR (Turkey)
// Payment links: POST /odeme/api/link/create → link.
// HTTP client only — no vendor SDK.
// ============================================================

// PaytrGateway implements paygate.PaymentGateway for PayTR.
type PaytrGateway struct {
	merchantID   string
	merchantKey  string
	merchantSalt string
}

// NewPaytr constructs a PaytrGateway from the merchant's stored settings.
//
// Settings keys:
//
//	merchant_id    — PayTR merchant ID
//	merchant_key   — PayTR merchant key
//	merchant_salt  — PayTR merchant salt
func NewPaytr(settings map[string]string) paygate.PaymentGateway {
	g := &PaytrGateway{}
	if settings != nil {
		g.merchantID = settings["merchant_id"]
		g.merchantKey = settings["merchant_key"]
		g.merchantSalt = settings["merchant_salt"]
	}
	return g
}

func (g *PaytrGateway) Name() string { return "paytr" }

// paytrAPIBase is overridable for tests.
var paytrAPIBase = "https://www.paytr.com"

// paytrHMAC returns base64(HMAC-SHA256(data, merchant_key)) — PayTR's
func (g *PaytrGateway) paytrHMAC(data string) string {
	mac := hmac.New(sha256.New, []byte(g.merchantKey))
	mac.Write([]byte(data))
	return base64.StdEncoding.EncodeToString(mac.Sum(nil))
}

// paytrPost posts a form-encoded body to a PayTR endpoint and decodes the
// JSON reply
func (g *PaytrGateway) paytrPost(ctx context.Context, path string, form url.Values, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, paytrAPIBase+path,
		strings.NewReader(form.Encode()))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := doHTTP(req)
	if err != nil {
		return fmt.Errorf("paytr: http: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode >= 400 {
		return fmt.Errorf("paytr: API returned %s: %s", resp.Status, truncate(string(body), 300))
	}
	if out != nil && len(body) > 0 {
		if err := json.Unmarshal(body, out); err != nil {
			return fmt.Errorf("paytr: invalid API response: %s", truncate(string(body), 300))
		}
	}
	return nil
}

func notAlphanumeric(r rune) bool {
	return (r < '0' || r > '9') && (r < 'A' || r > 'Z') && (r < 'a' || r > 'z')
}

// CreateCheckout creates a PayTR payment link:
//
//	POST /odeme/api/link/create → {status: "success", id, link}
//	paytr_token = base64(hmac_sha256(name + price + currency +
//	    max_installment + link_type + lang + min_count + merchant_salt, merchant_key))
//
// price is in 1/100 units. The order id travels as callback_id, which PayTR
// limits to letters and digits.
func (g *PaytrGateway) CreateCheckout(ctx context.Context, order paygate.Order) (string, error) {
	if g.merchantID == "" || g.merchantKey == "" || g.merchantSalt == "" {
		return "", fmt.Errorf("paytr: merchant_id, merchant_key, and merchant_salt required")
	}
	if order.Amount.LessThanOrEqual(decimal.Zero) {
		return "", fmt.Errorf("paytr: amount must be positive")
	}

	currency := strings.ToUpper(order.Currency)
	if currency == "TRY" {
		currency = "TL" // ISO 4217 code for PayTR's "TL"
	}
	switch currency {
	case "GBP", "USD", "EUR", "TL", "RUB":
	default:
		return "", fmt.Errorf("paytr: currency %s is not supported by PayTR", order.Currency)
	}

	name := clip(order.Description, 200)
	callbackLink := order.WebhookURL
	switch {
	case len(name) < 4:
		return "", fmt.Errorf("paytr: description must have at least 4 characters")
	case callbackLink == "":
		return "", fmt.Errorf("paytr: webhook_url required")
	case order.OrderID == "" || len(order.OrderID) > 64 || strings.IndexFunc(order.OrderID, notAlphanumeric) >= 0:
		return "", fmt.Errorf("paytr: order id must be 1 to 64 letters and digits")
	}

	price := order.Amount.Shift(2).Round(0).String() // kuruş, cents
	const maxInstallment, linkType, lang, minCount = "12", "product", "tr", "1"

	form := url.Values{}
	form.Set("merchant_id", g.merchantID)
	form.Set("name", name)
	form.Set("price", price)
	form.Set("currency", currency)
	form.Set("max_installment", maxInstallment)
	form.Set("link_type", linkType)
	form.Set("lang", lang)
	form.Set("min_count", minCount)
	form.Set("max_count", "1") // sell the link once
	form.Set("callback_link", callbackLink)
	form.Set("callback_id", order.OrderID)
	form.Set("paytr_token", g.paytrHMAC(
		name+price+currency+maxInstallment+linkType+lang+minCount+g.merchantSalt))

	var out struct {
		Status string `json:"status"`
		ErrMsg string `json:"err_msg"`
		Link   string `json:"link"`
	}
	if err := g.paytrPost(ctx, "/odeme/api/link/create", form, &out); err != nil {
		return "", err
	}
	if out.Status != "success" || out.Link == "" {
		return "", fmt.Errorf("paytr: %s", firstNonEmpty(out.ErrMsg, "payment link creation failed"))
	}
	return out.Link, nil
}

// HandleWebhook verifies PayTR's callback. The hash of a payment link is
//
//	base64(hmac_sha256(callback_id + merchant_oid + merchant_salt + status + total_amount, merchant_key))
//
// and the iFrame API uses the same without callback_id. PayTR repeats the
// callback until the response body is exactly "OK", which paygate.Handler
// sends.
func (g *PaytrGateway) HandleWebhook(ctx context.Context, payload []byte, headers http.Header) (paygate.OrderResult, error) {
	if g.merchantKey == "" || g.merchantSalt == "" {
		return paygate.OrderResult{}, fmt.Errorf("paytr: merchant_key and merchant_salt required")
	}
	form, err := url.ParseQuery(string(payload))
	if err != nil {
		return paygate.OrderResult{}, fmt.Errorf("paytr: invalid callback payload: %w", err)
	}
	callbackID, merchantOID := form.Get("callback_id"), form.Get("merchant_oid")
	if merchantOID == "" {
		return paygate.OrderResult{}, fmt.Errorf("paytr: merchant_oid missing in callback")
	}
	expected := g.paytrHMAC(callbackID + merchantOID + g.merchantSalt +
		form.Get("status") + form.Get("total_amount"))
	if !hmac.Equal([]byte(expected), []byte(form.Get("hash"))) {
		return paygate.OrderResult{}, fmt.Errorf("paytr: callback hash missing or wrong")
	}

	status := paygate.StatusFailed
	if form.Get("status") == "success" {
		status = paygate.StatusSucceeded
	}
	return paygate.OrderResult{
		OrderID:       firstNonEmpty(callbackID, merchantOID),
		PaymentStatus: status,
		TransactionID: merchantOID, // refunds need it
		RawResponse:   payload,
	}, nil
}

// Refund issues a refund:
//
//	POST /odeme/iade {merchant_id, merchant_oid, return_amount: "11.97", paytr_token}
//	paytr_token = base64(hmac_sha256(merchant_id + merchant_oid + return_amount +
//	    merchant_salt, merchant_key))
//
// order.TransactionID must be the merchant_oid from the webhook result.
func (g *PaytrGateway) Refund(ctx context.Context, order paygate.Order, amount decimal.Decimal) error {
	if g.merchantID == "" || g.merchantKey == "" || g.merchantSalt == "" {
		return fmt.Errorf("paytr: merchant_id, merchant_key, and merchant_salt required")
	}
	if amount.LessThanOrEqual(decimal.Zero) {
		return fmt.Errorf("paytr: refund amount must be positive")
	}
	merchantOID := order.TransactionID
	if merchantOID == "" {
		return fmt.Errorf("paytr: no merchant_oid known for order %s", order.OrderID)
	}
	value := amount.StringFixed(2)
	form := url.Values{}
	form.Set("merchant_id", g.merchantID)
	form.Set("merchant_oid", merchantOID)
	form.Set("return_amount", value)
	form.Set("paytr_token", g.paytrHMAC(g.merchantID+merchantOID+value+g.merchantSalt))

	var out struct {
		Status string `json:"status"`
		ErrMsg string `json:"err_msg"`
	}
	if err := g.paytrPost(ctx, "/odeme/iade", form, &out); err != nil {
		return err
	}
	if out.Status != "success" {
		return fmt.Errorf("paytr: %s", firstNonEmpty(out.ErrMsg, "refund request rejected"))
	}
	return nil
}

func init() {
	paygate.DefaultRegistry().Register(NewPaytr(nil))
	paygate.RegisterFactory("paytr", NewPaytr)
}
