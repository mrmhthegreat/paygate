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
	"strconv"
	"strings"

	"github.com/shopspring/decimal"

	"github.com/paygate-go/paygate"
)

// ============================================================
// PayTR (Turkey)
// Iframe checkout: POST /api/payment/... → paytr_token; the customer
// embeds https://www.paytr.com/odeme/guvenli/{paytr_token}.
// HTTP client only — no vendor SDK.
// ============================================================

// PaytrGateway implements paygate.PaymentGateway for PayTR.
type PaytrGateway struct {
	merchantID   string
	merchantKey  string
	merchantSalt string
	mode         string // "sandbox" or "live" (parsed for settings parity; the
}

// New constructs a PaytrGateway from the merchant's stored settings.
//
// Settings keys:
//
//	merchant_id    — PayTR merchant ID
//	merchant_key   — PayTR merchant key
//	merchant_salt  — PayTR merchant salt
//	mode           — "sandbox" or "live"
//	enabled        — "1" / "0"
func NewPaytr(settings map[string]string) paygate.PaymentGateway {
	g := &PaytrGateway{}
	if settings != nil {
		g.merchantID = settings["merchant_id"]
		g.merchantKey = settings["merchant_key"]
		g.merchantSalt = settings["merchant_salt"]
		if m := settings["mode"]; m != "" {
			g.mode = m
		}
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
	resp, err := sharedHTTPClient.Do(req)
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

// CreateCheckout creates a PayTR product payment link and returns the secure
// payment URL.
//
// {merchant_id, name, price, currency, max_installment, link_type: "product",
// lang, paytr_token, user_name, email, callback_link, callback_id,
// min_count: 1} where
//
//	paytr_token = base64(hmac_sha256(
//	    name . price . currency . max_installment . "product" . lang . "1"
//	    . merchant_salt, merchant_key))
//
// The customer embeds
// https://www.paytr.com/odeme/guvenli/{paytr_token} in an iframe, which is the
// URL we return.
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

	// max_installment = price is the default.
	name := truncate(order.Description, 200)
	callbackLink := order.WebhookURL
	if callbackLink == "" {
		callbackLink = order.RedirectURL
	}
	for _, m := range []struct{ field, value string }{
		{"name", name},
		{"user_name", order.CustomerName},
		{"email", order.CustomerEmail},
		{"callback_link", callbackLink},
	} {
		if m.value == "" {
			return "", fmt.Errorf("paytr: required parameter missing: %s", m.field)
		}
	}

	price := order.Amount.IntPart()
	maxInstallment := price
	lang := "tr"
	tokenStr := name + strconv.FormatInt(price, 10) + currency +
		strconv.FormatInt(maxInstallment, 10) + "product" + lang + "1"
	paytrToken := g.paytrHMAC(tokenStr + g.merchantSalt)

	form := url.Values{}
	form.Set("merchant_id", g.merchantID)
	form.Set("name", name)
	form.Set("price", strconv.FormatInt(price, 10))
	form.Set("currency", currency)
	form.Set("max_installment", strconv.FormatInt(maxInstallment, 10))
	form.Set("link_type", "product")
	form.Set("lang", lang)
	form.Set("paytr_token", paytrToken)
	form.Set("user_name", order.CustomerName)
	form.Set("email", order.CustomerEmail)
	form.Set("callback_link", callbackLink)
	form.Set("callback_id", order.OrderID)
	form.Set("min_count", "1")

	var out struct {
		Status string `json:"status"`
		ErrMsg string `json:"err_msg"`
	}
	if err := g.paytrPost(ctx, "/odeme/api/link/create", form, &out); err != nil {
		return "", err
	}
	if out.Status == "error" {
		msg := out.ErrMsg
		if msg == "" {
			msg = "unknown error"
		}
		return "", fmt.Errorf("paytr: %s", msg)
	}
	if out.Status == "failed" {
		return "", fmt.Errorf("paytr: payment link creation failed")
	}
	return paytrAPIBase + "/odeme/guvenli/" + paytrToken, nil
}

// HandleWebhook verifies the PayTR callback and parses the notification.
//
// the order succeeded, anything else is failed (the link flow carries no
// callback signature). Classic PayTR iframe callbacks POST a base64
// HMAC-SHA256 `hash` over merchant_oid + status + total_amount + fail_reason +
// retry_count + installments + merchant_salt — we verify it when present.
func (g *PaytrGateway) HandleWebhook(ctx context.Context, payload []byte, headers http.Header) (paygate.OrderResult, error) {
	if g.merchantKey == "" || g.merchantSalt == "" {
		return paygate.OrderResult{}, fmt.Errorf("paytr: merchant_key and merchant_salt required")
	}
	form, err := url.ParseQuery(string(payload))
	if err != nil {
		return paygate.OrderResult{}, fmt.Errorf("paytr: invalid callback payload: %w", err)
	}

	merchantOID := form.Get("merchant_oid")
	if merchantOID == "" {
		merchantOID = form.Get("order_id") // link-flow redirect param
	}
	if merchantOID == "" {
		merchantOID = form.Get("callback_id") // PayTR echoes the callback id
	}
	if merchantOID == "" {
		return paygate.OrderResult{}, fmt.Errorf("paytr: merchant_oid missing in callback")
	}

	if hash := form.Get("hash"); hash != "" {
		hashStr := merchantOID + form.Get("status") + form.Get("total_amount") +
			form.Get("fail_reason") + form.Get("retry_count") + form.Get("installments") +
			g.merchantSalt
		if hash != g.paytrHMAC(hashStr) {
			return paygate.OrderResult{}, fmt.Errorf("paytr: callback hash mismatch")
		}
	}

	successParam := form.Get("success")
	success := successParam != "" && successParam != "0"
	status := paygate.StatusFailed
	if form.Get("status") == "success" || success {
		status = paygate.StatusSucceeded
	}

	// PayTR tracks the transaction by merchant_oid (our order reference).
	return paygate.OrderResult{
		OrderID:       merchantOID,
		PaymentStatus: status,
		TransactionID: merchantOID,
		RawResponse:   payload,
	}, nil
}

// Refund issues a PayTR refund via POST /odeme/iade:
//
//	{merchant_id, merchant_oid, refund_amount (kuruş), paytr_token =
//	 base64(hmac_sha256(merchant_id . merchant_oid . refund_amount .
//	 merchant_salt, merchant_key))}
func (g *PaytrGateway) Refund(ctx context.Context, order paygate.Order, amount decimal.Decimal) error {
	if g.merchantID == "" || g.merchantKey == "" || g.merchantSalt == "" {
		return fmt.Errorf("paytr: merchant_id, merchant_key, and merchant_salt required")
	}
	if amount.LessThanOrEqual(decimal.Zero) {
		return fmt.Errorf("paytr: refund amount must be positive")
	}
	merchantOID := order.TransactionID
	if merchantOID == "" {
		merchantOID = order.OrderID
	}
	// PayTR expects amounts in kuruş (1/100 TRY) as an integer.
	kurus := amount.Mul(decimal.NewFromInt(100)).IntPart()
	kurusStr := strconv.FormatInt(kurus, 10)

	form := url.Values{}
	form.Set("merchant_id", g.merchantID)
	form.Set("merchant_oid", merchantOID)
	form.Set("refund_amount", kurusStr)
	form.Set("paytr_token", g.paytrHMAC(g.merchantID+merchantOID+kurusStr+g.merchantSalt))

	var out struct {
		Status string `json:"status"`
		ErrMsg string `json:"err_msg"`
	}
	if err := g.paytrPost(ctx, "/odeme/iade", form, &out); err != nil {
		return err
	}
	if out.Status != "success" {
		msg := out.ErrMsg
		if msg == "" {
			msg = "refund request rejected"
		}
		return fmt.Errorf("paytr: %s", msg)
	}
	return nil
}

func init() {
	paygate.DefaultRegistry().Register(NewPaytr(nil))
	paygate.RegisterFactory("paytr", NewPaytr)
}
