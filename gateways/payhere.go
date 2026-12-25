package gateways

import (
	"context"
	"crypto/hmac"
	"crypto/md5"
	"encoding/hex"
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
// PayHere (Sri Lanka)
// HTTP client only — no vendor SDK.
// ============================================================

// PayhereGateway implements paygate.PaymentGateway for PayHere.
type PayhereGateway struct {
	merchantID     string
	merchantSecret string
	appID          string // app credentials for the merchant API (verifyTransaction)
	appSecret      string
	mode           string // "sandbox" or "live"
}

// NewPayhere constructs a PayhereGateway from the merchant's stored settings.
//
// Settings keys:
//
//	merchant_id      — PayHere merchant ID
//	merchant_secret  — PayHere merchant secret (MD5 sign)
//	app_id           — PayHere app ID (merchant API / verification)
//	app_secret       — PayHere app secret (merchant API / verification)
//	mode             — "sandbox" or "live"
func NewPayhere(settings map[string]string) paygate.PaymentGateway {
	g := &PayhereGateway{mode: "sandbox"}
	if settings != nil {
		g.merchantID = settings["merchant_id"]
		g.merchantSecret = settings["merchant_secret"]
		g.appID = settings["app_id"]
		g.appSecret = settings["app_secret"]
		if m := settings["mode"]; m != "" {
			g.mode = m
		}
	}
	return g
}

func (g *PayhereGateway) Name() string { return "payhere" }

// payhereLiveAPIBase and payhereSandboxAPIBase are overridable for tests.
var (
	payhereLiveAPIBase    = "https://www.payhere.lk"
	payhereSandboxAPIBase = "https://sandbox.payhere.lk"
)

// payhereBase returns the host for the configured mode.
func (g *PayhereGateway) payhereBase() string {
	if g.mode == "live" {
		return payhereLiveAPIBase
	}
	return payhereSandboxAPIBase
}

// payhereMD5 returns the lowercase hex MD5 digest of s.
func (g *PayhereGateway) payhereMD5(s string) string {
	sum := md5.Sum([]byte(s))
	return hex.EncodeToString(sum[:])
}

// CreateCheckout builds the PayHere checkout form with the MD5 hash.
//
//	hashedSecret  = strtoupper(md5(merchant_secret))
//	hash          = strtoupper(md5(merchant_id + order_id + amount +
//	                       currency + hashedSecret))
//
// PayHere takes a browser POST to {base}/pay/checkout, so the result is a
// self-submitting page; send it with paygate.Redirect.
func (g *PayhereGateway) CreateCheckout(ctx context.Context, order paygate.Order) (string, error) {
	if g.merchantID == "" || g.merchantSecret == "" {
		return "", fmt.Errorf("payhere: merchant_id and merchant_secret required")
	}
	if order.Amount.LessThanOrEqual(decimal.Zero) {
		return "", fmt.Errorf("payhere: amount must be positive")
	}

	amount := order.Amount.StringFixed(2)
	hashedSecret := strings.ToUpper(g.payhereMD5(g.merchantSecret))
	hash := strings.ToUpper(g.payhereMD5(g.merchantID + order.OrderID + amount + order.Currency + hashedSecret))

	// ?status=success|failed|notify; here the redirect and webhook URLs come
	// from the order.
	returnURL := order.RedirectURL
	if returnURL == "" {
		returnURL = order.WebhookURL
	}
	notifyURL := order.WebhookURL
	if notifyURL == "" {
		notifyURL = returnURL
	}

	first, last := splitName(order.CustomerName)
	fields := []formField{
		{"merchant_id", g.merchantID},
		{"return_url", returnURL},
		{"cancel_url", returnURL},
		{"notify_url", notifyURL},
		{"order_id", order.OrderID},
		{"items", firstNonEmpty(order.Description, "Order "+order.OrderID)},
		{"currency", order.Currency},
		{"amount", amount},
		{"first_name", first},
		{"last_name", last},
		{"email", order.CustomerEmail},
		{"phone", order.CustomerPhone},
		{"address", ""},
		{"city", ""},
		{"country", "Sri Lanka"},
		{"hash", hash},
	}

	return postForm(g.payhereBase()+"/pay/checkout", fields), nil
}

// HandleWebhook parses the PayHere notification and normalizes the result.
//
// The notify signature (md5sig) is required:
//
//	md5sig = strtoupper(md5(merchant_id + order_id + payhere_amount +
//	           payhere_currency + status_code + strtoupper(md5(merchant_secret))))
//
// and map status_code: 2 → succeeded, 0 → pending, -1/-2 → failed, -3 → refunded. The
// transaction is re-verified through payhereSearch when app credentials are
// configured.
func (g *PayhereGateway) HandleWebhook(ctx context.Context, payload []byte, headers http.Header) (paygate.OrderResult, error) {
	if g.merchantSecret == "" {
		return paygate.OrderResult{}, fmt.Errorf("payhere: merchant_secret required for signature verification")
	}
	form, err := url.ParseQuery(string(payload))
	if err != nil {
		return paygate.OrderResult{}, fmt.Errorf("payhere: invalid callback payload: %w", err)
	}
	orderID := form.Get("order_id")
	if orderID == "" {
		return paygate.OrderResult{}, fmt.Errorf("payhere: order_id missing in callback")
	}

	expected := strings.ToUpper(g.payhereMD5(
		form.Get("merchant_id") + orderID + form.Get("payhere_amount") +
			form.Get("payhere_currency") + form.Get("status_code") +
			strings.ToUpper(g.payhereMD5(g.merchantSecret))))
	if !hmac.Equal([]byte(expected), []byte(strings.ToUpper(form.Get("md5sig")))) {
		return paygate.OrderResult{}, fmt.Errorf("payhere: callback signature missing or wrong")
	}

	status := paygate.StatusFailed // -1 cancelled, -2 failed
	switch form.Get("status_code") {
	case "2":
		status = paygate.StatusSucceeded
	case "0":
		status = paygate.StatusPending
	case "-3": // chargeback
		status = paygate.StatusRefunded
	}

	// With app credentials, confirm through the merchant API too: an explicit
	// record that has not been RECEIVED downgrades a success callback, while
	// API errors (sandbox) leave the callback result untouched.
	if status == paygate.StatusSucceeded && g.appID != "" && g.appSecret != "" {
		if received, found, err := g.payhereSearch(ctx, orderID); err == nil && found && !received {
			status = paygate.StatusFailed
		}
	}

	return paygate.OrderResult{
		OrderID:       orderID,
		PaymentStatus: status,
		TransactionID: form.Get("payment_id"),
		RawResponse:   payload,
	}, nil
}

// Refund is not implemented: refunds are made from the PayHere portal.
func (g *PayhereGateway) Refund(ctx context.Context, order paygate.Order, amount decimal.Decimal) error {
	return refundUnsupported("payhere")
}

// payhereSearch asks the merchant API whether an order was paid: a token from
// /merchant/v1/oauth/token, then /merchant/v1/payment/search?order_id=...
func (g *PayhereGateway) payhereSearch(ctx context.Context, orderID string) (received, found bool, err error) {
	base := g.payhereBase()

	tokenForm := url.Values{"grant_type": {"client_credentials"}}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"/merchant/v1/oauth/token",
		strings.NewReader(tokenForm.Encode()))
	if err != nil {
		return false, false, err
	}
	req.SetBasicAuth(g.appID, g.appSecret)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := doHTTP(req)
	if err != nil {
		return false, false, fmt.Errorf("payhere: http: %w", err)
	}
	tokenBody, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	_ = resp.Body.Close()
	if resp.StatusCode >= 400 {
		return false, false, fmt.Errorf("payhere: token generation failed (%s)", resp.Status)
	}
	var tok struct {
		AccessToken string `json:"access_token"`
	}
	if err := json.Unmarshal(tokenBody, &tok); err != nil || tok.AccessToken == "" {
		return false, false, fmt.Errorf("payhere: token generation failed")
	}

	searchURL := base + "/merchant/v1/payment/search?order_id=" + url.QueryEscape(orderID)
	req, err = http.NewRequestWithContext(ctx, http.MethodGet, searchURL, nil)
	if err != nil {
		return false, false, err
	}
	req.Header.Set("Authorization", "Bearer "+tok.AccessToken)
	resp, err = doHTTP(req)
	if err != nil {
		return false, false, fmt.Errorf("payhere: http: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode >= 400 {
		return false, false, fmt.Errorf("payhere: payment search failed (%s)", resp.Status)
	}
	var out struct {
		Data []struct {
			Status string `json:"status"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &out); err != nil {
		return false, false, fmt.Errorf("payhere: decode response: %w", err)
	}
	if len(out.Data) == 0 {
		return false, false, nil
	}
	return out.Data[0].Status == "RECEIVED", true, nil
}

func init() {
	paygate.DefaultRegistry().Register(NewPayhere(nil))
	paygate.RegisterFactory("payhere", NewPayhere)
}
