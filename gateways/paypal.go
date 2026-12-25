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

	"github.com/shopspring/decimal"

	"github.com/mrmhthegreat/paygate"
)

// ============================================================
// PayPal
// direct REST calls — OAuth2 token + Orders v2 API.
// ============================================================

// PaypalGateway implements paygate.PaymentGateway for PayPal.
type PaypalGateway struct {
	clientID     string // PayPal REST client ID
	clientSecret string // PayPal REST secret
	mode         string // "sandbox" or "live"
	webhookID    string // optional, for webhook verification
	// hostOverride (tests only) replaces the API base URL.
	hostOverride string
}

// NewPaypal constructs a PaypalGateway from the merchant's stored settings.
//
// Settings keys:
//
//	client_id      — PayPal REST client ID
//	client_secret — PayPal REST secret
//	mode           — "sandbox" or "live"
//	webhook_id     — PayPal webhook ID for signature verification
func NewPaypal(settings map[string]string) paygate.PaymentGateway {
	g := &PaypalGateway{mode: "live"}
	if settings != nil {
		g.clientID = settings["client_id"]
		g.clientSecret = settings["client_secret"]
		if m := settings["mode"]; m != "" {
			g.mode = m
		}
		g.webhookID = settings["webhook_id"]
	}
	return g
}

func (g *PaypalGateway) Name() string { return "paypal" }

// apiBase returns the PayPal API host for the configured mode.
func (g *PaypalGateway) apiBase() string {
	if g.hostOverride != "" {
		return g.hostOverride
	}
	if g.mode == "sandbox" {
		return "https://api-m.sandbox.paypal.com"
	}
	return "https://api-m.paypal.com"
}

// paypalToken caches an OAuth2 access token until it nears expiry.
type paypalToken struct {
	value     string
	expiresAt int64 // unix seconds
}

var (
	paypalTokenMu    sync.Mutex
	paypalTokenCache = map[string]paypalToken{}
)

// tokenKey identifies the credentials a cached token belongs to. The host is
// part of it so sandbox and live tokens never mix.
func (g *PaypalGateway) tokenKey() string {
	return g.apiBase() + "|" + g.clientID + "|" + callbackToken(g.clientSecret, "token")
}

// accessToken returns a cached OAuth2 token or requests a new one.
func (g *PaypalGateway) accessToken(ctx context.Context) (string, error) {
	if g.clientID == "" || g.clientSecret == "" {
		return "", fmt.Errorf("paypal: client_id and client_secret required")
	}
	key := g.tokenKey()
	paypalTokenMu.Lock()
	tok, ok := paypalTokenCache[key]
	paypalTokenMu.Unlock()
	if ok && tok.expiresAt > nowFunc().Unix()+60 {
		return tok.value, nil
	}

	form := url.Values{}
	form.Set("grant_type", "client_credentials")
	req, err := http.NewRequestWithContext(ctx, http.MethodPost,
		g.apiBase()+"/v1/oauth2/token", strings.NewReader(form.Encode()))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth(g.clientID, g.clientSecret)
	resp, err := doHTTP(req)
	if err != nil {
		return "", fmt.Errorf("paypal: oauth: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode >= 400 {
		return "", fmt.Errorf("paypal: oauth returned %s: %s", resp.Status, truncate(string(body), 300))
	}
	var out struct {
		AccessToken string `json:"access_token"`
		ExpiresIn   int64  `json:"expires_in"`
	}
	if err := json.Unmarshal(body, &out); err != nil || out.AccessToken == "" {
		return "", fmt.Errorf("paypal: oauth: invalid token response")
	}
	paypalTokenMu.Lock()
	paypalTokenCache[key] = paypalToken{
		value:     out.AccessToken,
		expiresAt: nowFunc().Unix() + out.ExpiresIn,
	}
	paypalTokenMu.Unlock()
	return out.AccessToken, nil
}

// paypalAmount formats an amount; PayPal rejects decimals for these three.
func paypalAmount(amount decimal.Decimal, currency string) string {
	switch strings.ToUpper(currency) {
	case "HUF", "JPY", "TWD":
		return amount.StringFixed(0)
	}
	return amount.StringFixed(2)
}

// paypalCall performs an authenticated JSON call against the PayPal API. A
// json.RawMessage body is sent byte for byte. requestID, when not empty, makes
// the call safe to repeat.
func (g *PaypalGateway) paypalCall(ctx context.Context, method, path, requestID string, body any, out any) error {
	token, err := g.accessToken(ctx)
	if err != nil {
		return err
	}
	var reader io.Reader
	if raw, ok := body.(json.RawMessage); ok {
		reader = bytes.NewReader(raw)
	} else if body != nil {
		b, merr := json.Marshal(body)
		if merr != nil {
			return merr
		}
		reader = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, g.apiBase()+path, reader)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	if requestID != "" {
		req.Header.Set("PayPal-Request-Id", clip(requestID, 108))
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := doHTTP(req)
	if err != nil {
		return fmt.Errorf("paypal: http: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode >= 400 {
		return fmt.Errorf("paypal: API returned %s: %s", resp.Status, truncate(string(respBody), 300))
	}
	if out != nil && len(respBody) > 0 {
		if err := json.Unmarshal(respBody, out); err != nil {
			return fmt.Errorf("paypal: decode response: %w", err)
		}
	}
	return nil
}

// CreateCheckout creates a PayPal Order and returns the approve URL.
// follows the provider's create-order flow:
//
//	POST /v2/checkout/orders {intent: "CAPTURE", purchase_units: [{
//	    reference_id: orderID, amount: {currency_code, value}}],
//	    payment_source: {paypal: {experience_context: {return_url, cancel_url}}}}]
//	→ links[rel=approve].href
func (g *PaypalGateway) CreateCheckout(ctx context.Context, order paygate.Order) (string, error) {
	if g.clientID == "" || g.clientSecret == "" {
		return "", fmt.Errorf("paypal: client_id and client_secret required")
	}
	if order.Amount.LessThanOrEqual(decimal.Zero) {
		return "", fmt.Errorf("paypal: amount must be positive")
	}
	returnURL := firstNonEmpty(order.RedirectURL, order.WebhookURL)
	if returnURL == "" {
		return "", fmt.Errorf("paypal: redirect_url required")
	}
	cancelURL := returnURL

	payload := map[string]any{
		"intent": "CAPTURE",
		"purchase_units": []map[string]any{{
			"reference_id": order.OrderID,
			// custom_id is copied to captures and refunds.
			"custom_id":   order.OrderID,
			"description": clip(order.Description, 127),
			"amount": map[string]string{
				"currency_code": order.Currency,
				"value":         paypalAmount(order.Amount, order.Currency),
			},
		}},
		"payment_source": map[string]any{
			"paypal": map[string]any{
				"experience_context": map[string]any{
					"return_url":  returnURL,
					"cancel_url":  cancelURL,
					"user_action": "PAY_NOW",
				},
			},
		},
	}

	var out struct {
		ID    string `json:"id"`
		Links []struct {
			HRef string `json:"href"`
			Rel  string `json:"rel"`
		} `json:"links"`
	}
	if err := g.paypalCall(ctx, http.MethodPost, "/v2/checkout/orders", "", payload, &out); err != nil {
		return "", err
	}
	for _, l := range out.Links {
		if l.Rel == "approve" || l.Rel == "payer-action" {
			return l.HRef, nil
		}
	}
	return "", fmt.Errorf("paypal: order created but no approve link returned")
}

// paypalCapture is a capture, or a refund, which has the same shape here.
type paypalCapture struct {
	ID       string `json:"id"`
	Status   string `json:"status"`
	CustomID string `json:"custom_id"`
}

// paypalOrder is the subset of an Orders v2 object we read.
type paypalOrder struct {
	ID            string `json:"id"`
	Status        string `json:"status"`
	PurchaseUnits []struct {
		ReferenceID string `json:"reference_id"`
		CustomID    string `json:"custom_id"`
		Payments    struct {
			Captures []paypalCapture `json:"captures"`
		} `json:"payments"`
	} `json:"purchase_units"`
}

// HandleWebhook verifies the event with PayPal's
// /v1/notifications/verify-webhook-signature and normalizes it.
//
// CHECKOUT.ORDER.APPROVED means the buyer agreed to pay, not that money has
// moved, so the adapter captures the order at that point and reports what the
// capture returned. Subscribe the webhook to CHECKOUT.ORDER.APPROVED and to
// the PAYMENT.CAPTURE.* events.
func (g *PaypalGateway) HandleWebhook(ctx context.Context, payload []byte, headers http.Header) (paygate.OrderResult, error) {
	if headers.Get("Paypal-Transmission-Id") == "" {
		return paygate.OrderResult{}, fmt.Errorf("paypal: missing PayPal webhook headers")
	}
	if g.webhookID == "" {
		return paygate.OrderResult{}, fmt.Errorf("paypal: webhook_id not configured")
	}
	if !json.Valid(payload) {
		return paygate.OrderResult{}, fmt.Errorf("paypal: invalid webhook payload")
	}

	// PayPal checks the event exactly as it was sent, so splice the raw bytes
	// into the request instead of encoding them again.
	verify, err := json.Marshal(map[string]string{
		"auth_algo":         headers.Get("Paypal-Auth-Algo"),
		"cert_url":          headers.Get("Paypal-Cert-Url"),
		"transmission_id":   headers.Get("Paypal-Transmission-Id"),
		"transmission_sig":  headers.Get("Paypal-Transmission-Sig"),
		"transmission_time": headers.Get("Paypal-Transmission-Time"),
		"webhook_id":        g.webhookID,
	})
	if err != nil {
		return paygate.OrderResult{}, err
	}
	body := append(verify[:len(verify)-1:len(verify)-1], `,"webhook_event":`...)
	body = append(append(body, payload...), '}')
	var verdict struct {
		VerificationStatus string `json:"verification_status"`
	}
	if err := g.paypalCall(ctx, http.MethodPost, "/v1/notifications/verify-webhook-signature", "", json.RawMessage(body), &verdict); err != nil {
		return paygate.OrderResult{}, fmt.Errorf("paypal: verify webhook: %w", err)
	}
	if verdict.VerificationStatus != "SUCCESS" {
		return paygate.OrderResult{}, fmt.Errorf("paypal: webhook signature verification failed (%s)", verdict.VerificationStatus)
	}

	var event struct {
		EventType string          `json:"event_type"`
		Resource  json.RawMessage `json:"resource"`
	}
	if err := json.Unmarshal(payload, &event); err != nil {
		return paygate.OrderResult{}, fmt.Errorf("paypal: invalid webhook payload: %w", err)
	}

	if strings.HasPrefix(event.EventType, "CHECKOUT.ORDER.") {
		var ord paypalOrder
		if err := json.Unmarshal(event.Resource, &ord); err != nil {
			return paygate.OrderResult{}, fmt.Errorf("paypal: invalid order resource: %w", err)
		}
		if event.EventType == "CHECKOUT.ORDER.APPROVED" {
			captured, err := g.captureOrder(ctx, ord.ID)
			if err != nil {
				return paygate.OrderResult{}, err
			}
			return paypalOrderResult(captured, ord, payload)
		}
		return paypalOrderResult(ord, ord, payload)
	}

	var res paypalCapture
	if err := json.Unmarshal(event.Resource, &res); err != nil {
		return paygate.OrderResult{}, fmt.Errorf("paypal: invalid resource: %w", err)
	}
	if res.CustomID == "" {
		return paygate.OrderResult{}, fmt.Errorf("paypal: %s has no order id: %w", event.EventType, paygate.ErrIgnored)
	}
	status := paygate.StatusPending
	switch event.EventType {
	case "PAYMENT.CAPTURE.COMPLETED":
		status = paygate.StatusSucceeded
	case "PAYMENT.CAPTURE.DENIED", "PAYMENT.CAPTURE.DECLINED":
		status = paygate.StatusFailed
	case "PAYMENT.CAPTURE.REFUNDED", "PAYMENT.CAPTURE.REVERSED":
		status = paygate.StatusRefunded
	}
	return paygate.OrderResult{
		OrderID: res.CustomID, PaymentStatus: status, TransactionID: res.ID, RawResponse: payload,
	}, nil
}

// captureOrder collects the money for an approved order. PayPal may deliver
// the event twice; an order that is already captured is simply read back.
func (g *PaypalGateway) captureOrder(ctx context.Context, id string) (paypalOrder, error) {
	var ord paypalOrder
	if id == "" {
		return ord, fmt.Errorf("paypal: order id missing in event")
	}
	path := "/v2/checkout/orders/" + url.PathEscape(id)
	err := g.paypalCall(ctx, http.MethodPost, path+"/capture", "capture-"+id, struct{}{}, &ord)
	if err != nil && strings.Contains(err.Error(), "ORDER_ALREADY_CAPTURED") {
		ord = paypalOrder{}
		err = g.paypalCall(ctx, http.MethodGet, path, "", nil, &ord)
	}
	if err != nil {
		return ord, fmt.Errorf("paypal: capture: %w", err)
	}
	return ord, nil
}

// paypalOrderResult normalizes an order. The host's order id is taken from
// the order or, as capture responses can omit it, from the verified event.
func paypalOrderResult(ord, event paypalOrder, payload []byte) (paygate.OrderResult, error) {
	res := paygate.OrderResult{
		PaymentStatus: paygate.StatusPending, TransactionID: ord.ID, RawResponse: payload,
	}
	for _, o := range []paypalOrder{ord, event} {
		for _, pu := range o.PurchaseUnits {
			// PayPal calls a unit without a reference "default".
			ref := pu.ReferenceID
			if ref == "default" {
				ref = ""
			}
			res.OrderID = firstNonEmpty(res.OrderID, pu.CustomID, ref)
		}
	}
	if res.OrderID == "" {
		return res, fmt.Errorf("paypal: order %s has no order id: %w", ord.ID, paygate.ErrIgnored)
	}
	if ord.Status == "VOIDED" {
		res.PaymentStatus = paygate.StatusFailed
	}
	for _, pu := range ord.PurchaseUnits {
		for _, c := range pu.Payments.Captures {
			res.TransactionID = c.ID // refunds need the capture id
			switch c.Status {
			case "COMPLETED":
				res.PaymentStatus = paygate.StatusSucceeded
			case "DECLINED", "FAILED":
				res.PaymentStatus = paygate.StatusFailed
			case "REFUNDED", "PARTIALLY_REFUNDED":
				res.PaymentStatus = paygate.StatusRefunded
			}
		}
	}
	return res, nil
}

// Refund refunds a capture: POST /v2/payments/captures/{id}/refund. A zero
// amount refunds everything. order.TransactionID must be the capture id from
// the webhook result.
func (g *PaypalGateway) Refund(ctx context.Context, order paygate.Order, amount decimal.Decimal) error {
	if g.clientID == "" || g.clientSecret == "" {
		return fmt.Errorf("paypal: client_id and client_secret required")
	}
	if order.TransactionID == "" {
		return fmt.Errorf("paypal: no capture id known for order %s", order.OrderID)
	}
	payload := map[string]any{}
	if amount.GreaterThan(decimal.Zero) {
		payload["amount"] = map[string]string{
			"currency_code": order.Currency,
			"value":         paypalAmount(amount, order.Currency),
		}
	}
	var out struct {
		Status string `json:"status"`
	}
	if err := g.paypalCall(ctx, http.MethodPost,
		"/v2/payments/captures/"+url.PathEscape(order.TransactionID)+"/refund", "", payload, &out); err != nil {
		return err
	}
	if out.Status == "FAILED" || out.Status == "CANCELLED" {
		return fmt.Errorf("paypal: refund %s", strings.ToLower(out.Status))
	}
	return nil
}

func init() {
	paygate.DefaultRegistry().Register(NewPaypal(nil))
	paygate.RegisterFactory("paypal", NewPaypal)
}
