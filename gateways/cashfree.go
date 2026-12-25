package gateways

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/shopspring/decimal"

	"github.com/mrmhthegreat/paygate"
)

// ============================================================
// Cashfree
// HTTP client only — the Payment Links API (x-api-version 2023-08-01).
// ============================================================

// CashfreeGateway implements paygate.PaymentGateway for Cashfree.
type CashfreeGateway struct {
	appID     string
	secretKey string
	mode      string // "sandbox" or "live"
}

// NewCashfree constructs a CashfreeGateway from the merchant's stored settings.
//
// Settings keys:
//
//	app_id     — Cashfree App ID (x-client-id)
//	secret_key — Cashfree secret key (x-client-secret; also signs webhooks)
//
//	mode          — "sandbox" or "live"
func NewCashfree(settings map[string]string) paygate.PaymentGateway {
	g := &CashfreeGateway{mode: "sandbox"}
	if settings != nil {
		g.appID = settings["app_id"]
		g.secretKey = settings["secret_key"]
		if m := settings["mode"]; m != "" {
			g.mode = m
		}
	}
	return g
}

func (g *CashfreeGateway) Name() string { return "cashfree" }

// cashfreeSandboxAPIBase / cashfreeLiveAPIBase are the API hosts per mode,
// overridable for tests.
// otherwise sandbox.cashfree.com.
var (
	cashfreeSandboxAPIBase = "https://sandbox.cashfree.com"
	cashfreeLiveAPIBase    = "https://api.cashfree.com"
)

// cashfreeAPIBase returns the Cashfree host for the configured mode.
func (g *CashfreeGateway) cashfreeAPIBase() string {
	if g.mode == "live" || g.mode == "production" {
		return cashfreeLiveAPIBase
	}
	return cashfreeSandboxAPIBase
}

// cashfreeCall performs one REST call against the Cashfree API with the
// x-client-id / x-client-secret / x-api-version headers.
func (g *CashfreeGateway) cashfreeCall(ctx context.Context, method, path string, body any, out any) error {
	var reader io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return fmt.Errorf("cashfree: %w", err)
		}
		reader = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, g.cashfreeAPIBase()+path, reader)
	if err != nil {
		return fmt.Errorf("cashfree: %w", err)
	}
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("x-client-id", g.appID)
	req.Header.Set("x-client-secret", g.secretKey)
	req.Header.Set("x-api-version", "2023-08-01")
	resp, err := doHTTP(req)
	if err != nil {
		return fmt.Errorf("cashfree: http: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode >= 400 {
		msg := truncate(string(respBody), 300)
		var errOut struct {
			Message string `json:"message"`
		}
		if json.Unmarshal(respBody, &errOut) == nil && errOut.Message != "" {
			msg = errOut.Message
		}
		return fmt.Errorf("cashfree: %s", msg)
	}
	if out != nil && len(respBody) > 0 {
		if err := json.Unmarshal(respBody, out); err != nil {
			return fmt.Errorf("cashfree: decode response: %w", err)
		}
	}
	return nil
}

// CreateCheckout creates a Cashfree payment link and returns its link_url.
//
// order id and the flow redirects to link_url.
func (g *CashfreeGateway) CreateCheckout(ctx context.Context, order paygate.Order) (string, error) {
	if g.appID == "" || g.secretKey == "" {
		return "", fmt.Errorf("cashfree: app_id and secret_key required")
	}
	if order.Amount.LessThanOrEqual(decimal.Zero) {
		return "", fmt.Errorf("cashfree: amount must be positive")
	}
	currency := order.Currency
	if currency == "" {
		currency = "INR"
	}
	purpose := order.Description
	if purpose == "" {
		purpose = "Payment"
	}
	name := order.CustomerName
	if name == "" {
		name = "Customer"
	}
	email := order.CustomerEmail
	if email == "" {
		email = "customer@example.com"
	}
	returnURL := order.RedirectURL
	if returnURL == "" {
		returnURL = order.WebhookURL
	}

	reqBody := struct {
		LinkID          string      `json:"link_id"`
		LinkAmount      json.Number `json:"link_amount"`
		LinkCurrency    string      `json:"link_currency"`
		LinkPurpose     string      `json:"link_purpose"`
		CustomerDetails struct {
			Name  string `json:"customer_name"`
			Email string `json:"customer_email"`
			Phone string `json:"customer_phone"`
		} `json:"customer_details"`
		LinkNotify struct {
			SendSMS   bool `json:"send_sms"`
			SendEmail bool `json:"send_email"`
		} `json:"link_notify"`
		LinkAutoReminders bool   `json:"link_auto_reminders"`
		LinkExpiryTime    string `json:"link_expiry_time"`
		LinkMeta          struct {
			ReturnURL string `json:"return_url,omitempty"`
			NotifyURL string `json:"notify_url,omitempty"`
		} `json:"link_meta"`
	}{}
	reqBody.LinkID = order.OrderID
	reqBody.LinkAmount = jsonAmount(order.Amount.Round(2))
	reqBody.LinkCurrency = currency
	reqBody.LinkPurpose = purpose
	reqBody.CustomerDetails.Name = name
	reqBody.CustomerDetails.Email = email
	reqBody.CustomerDetails.Phone = firstNonEmpty(order.CustomerPhone, "9999999999")
	reqBody.LinkNotify.SendSMS = false
	reqBody.LinkNotify.SendEmail = false // the customer is redirected instead
	reqBody.LinkAutoReminders = false
	reqBody.LinkExpiryTime = nowFunc().UTC().Add(24 * time.Hour).Format("2006-01-02T15:04:05Z")
	reqBody.LinkMeta.ReturnURL = returnURL
	reqBody.LinkMeta.NotifyURL = order.WebhookURL

	var out struct {
		LinkID     string `json:"link_id"`
		LinkURL    string `json:"link_url"`
		LinkStatus string `json:"link_status"`
	}
	if err := g.cashfreeCall(ctx, http.MethodPost, "/pg/links", reqBody, &out); err != nil {
		return "", err
	}
	if out.LinkURL == "" {
		return "", fmt.Errorf("cashfree: link_url missing in response")
	}
	return out.LinkURL, nil
}

// cashfreeVerifySignature checks an old form callback: concatenate key+value of
// every field sorted by key, HMAC-SHA256 with the secret key, base64.
func (g *CashfreeGateway) cashfreeVerifySignature(form url.Values, signature string) bool {
	keys := make([]string, 0, len(form))
	for k := range form {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b strings.Builder
	for _, k := range keys {
		b.WriteString(k)
		b.WriteString(form.Get(k))
	}
	mac := hmac.New(sha256.New, []byte(g.secretKey))
	mac.Write([]byte(b.String()))
	computed := base64.StdEncoding.EncodeToString(mac.Sum(nil))
	return hmac.Equal([]byte(computed), []byte(signature))
}

// HandleWebhook verifies and normalizes a payment link event.
//
//	x-webhook-signature = base64(HMAC-SHA256(x-webhook-timestamp + raw body, secret_key))
//
// Form-encoded callbacks from the older API, which sign their sorted fields,
// are still accepted.
func (g *CashfreeGateway) HandleWebhook(ctx context.Context, payload []byte, headers http.Header) (paygate.OrderResult, error) {
	if g.secretKey == "" {
		return paygate.OrderResult{}, fmt.Errorf("cashfree: secret_key not configured")
	}
	if sig := headers.Get("X-Webhook-Signature"); sig != "" {
		expected := base64.StdEncoding.EncodeToString(
			hmacSHA256(g.secretKey, headers.Get("X-Webhook-Timestamp")+string(payload)))
		if !hmac.Equal([]byte(expected), []byte(sig)) {
			return paygate.OrderResult{}, fmt.Errorf("cashfree: signature mismatch")
		}
		var event struct {
			Type string `json:"type"`
			Data struct {
				LinkID     string `json:"link_id"`
				LinkStatus string `json:"link_status"`
				Order      struct {
					OrderID string `json:"order_id"`
				} `json:"order"`
			} `json:"data"`
		}
		if err := json.Unmarshal(payload, &event); err != nil {
			return paygate.OrderResult{}, fmt.Errorf("cashfree: invalid webhook payload: %w", err)
		}
		if event.Data.LinkID == "" {
			return paygate.OrderResult{}, fmt.Errorf("cashfree: %s has no link_id: %w", event.Type, paygate.ErrIgnored)
		}
		return paygate.OrderResult{
			OrderID:       event.Data.LinkID,
			PaymentStatus: cashfreeStatus(event.Data.LinkStatus),
			// Refunds are addressed to the order Cashfree made for the link.
			TransactionID: event.Data.Order.OrderID,
			RawResponse:   payload,
		}, nil
	}

	form, err := url.ParseQuery(string(payload))
	if err != nil {
		return paygate.OrderResult{}, fmt.Errorf("cashfree: invalid callback payload: %w", err)
	}
	signature := firstNonEmpty(form.Get("signature"), headers.Get("X-Cf-Signature"))
	form.Del("signature")
	if signature == "" {
		return paygate.OrderResult{}, fmt.Errorf("cashfree: missing signature")
	}
	if !g.cashfreeVerifySignature(form, signature) {
		return paygate.OrderResult{}, fmt.Errorf("cashfree: signature mismatch")
	}
	if form.Get("link_id") == "" {
		return paygate.OrderResult{}, fmt.Errorf("cashfree: missing link_id in callback")
	}
	return paygate.OrderResult{
		OrderID:       form.Get("link_id"),
		PaymentStatus: cashfreeStatus(form.Get("link_status")),
		TransactionID: form.Get("cf_payment_id"),
		RawResponse:   payload,
	}, nil
}

func cashfreeStatus(linkStatus string) string {
	switch strings.ToUpper(linkStatus) {
	case "PAID":
		return paygate.StatusSucceeded
	case "EXPIRED", "CANCELLED":
		return paygate.StatusFailed
	}
	return paygate.StatusPending // ACTIVE, PARTIALLY_PAID
}

// Refund issues a refund: POST /pg/orders/{order_id}/refunds. A zero amount
// refunds order.Amount. order.TransactionID must be the Cashfree order id
// from the webhook result.
func (g *CashfreeGateway) Refund(ctx context.Context, order paygate.Order, amount decimal.Decimal) error {
	if g.appID == "" || g.secretKey == "" {
		return fmt.Errorf("cashfree: app_id and secret_key required")
	}
	if order.TransactionID == "" {
		return fmt.Errorf("cashfree: no Cashfree order id known for order %s", order.OrderID)
	}
	if amount.LessThanOrEqual(decimal.Zero) {
		amount = order.Amount // full refund
	}
	if amount.LessThanOrEqual(decimal.Zero) {
		return fmt.Errorf("cashfree: refund amount must be positive")
	}
	var out struct {
		RefundStatus string `json:"refund_status"`
	}
	if err := g.cashfreeCall(ctx, http.MethodPost,
		"/pg/orders/"+url.PathEscape(order.TransactionID)+"/refunds", map[string]any{
			"refund_amount": jsonAmount(amount.Round(2)),
			"refund_id":     "refund_" + randomHex(12),
		}, &out); err != nil {
		return err
	}
	if out.RefundStatus == "CANCELLED" {
		return fmt.Errorf("cashfree: refund cancelled")
	}
	return nil
}

func init() {
	paygate.DefaultRegistry().Register(NewCashfree(nil))
	paygate.RegisterFactory("cashfree", NewCashfree)
}
