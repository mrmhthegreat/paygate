package gateways

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"

	"github.com/shopspring/decimal"

	"github.com/paygate-go/paygate"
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
//	enabled        — "1" / "0"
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
	paypalTokenMu    chanTokenMu
	paypalTokenCache map[string]*paypalToken // key: clientID
)

type chanTokenMu struct{ ch chan struct{} }

func (m *chanTokenMu) lock() {
	if m.ch == nil {
		m.ch = make(chan struct{}, 1)
	}
	m.ch <- struct{}{}
}
func (m *chanTokenMu) unlock() { <-m.ch }

// OAuthTokenCredential handshake.
func (g *PaypalGateway) accessToken(ctx context.Context) (string, error) {
	if g.clientID == "" || g.clientSecret == "" {
		return "", fmt.Errorf("paypal: client_id and client_secret required")
	}
	paypalTokenMu.lock()
	defer paypalTokenMu.unlock()
	if paypalTokenCache == nil {
		paypalTokenCache = map[string]*paypalToken{}
	}
	if tok, ok := paypalTokenCache[g.clientID]; ok && tok.expiresAt > nowFunc().Unix()+60 {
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
	resp, err := sharedHTTPClient.Do(req)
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
	paypalTokenCache[g.clientID] = &paypalToken{
		value:     out.AccessToken,
		expiresAt: nowFunc().Unix() + out.ExpiresIn,
	}
	return out.AccessToken, nil
}

// paypalCall performs an authenticated JSON call against the PayPal API.
func (g *PaypalGateway) paypalCall(ctx context.Context, method, path string, body any, out any) error {
	token, err := g.accessToken(ctx)
	if err != nil {
		return err
	}
	var reader io.Reader
	if body != nil {
		b, merr := json.Marshal(body)
		if merr != nil {
			return merr
		}
		reader = strings.NewReader(string(b))
	}
	req, err := http.NewRequestWithContext(ctx, method, g.apiBase()+path, reader)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := sharedHTTPClient.Do(req)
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
	returnURL := order.RedirectURL
	if returnURL == "" {
		returnURL = "/plans"
	}
	cancelURL := returnURL

	payload := map[string]any{
		"intent": "CAPTURE",
		"purchase_units": []map[string]any{{
			"reference_id": order.OrderID,
			"description":  truncate(order.Description, 127),
			"amount": map[string]string{
				"currency_code": order.Currency,
				"value":         order.Amount.StringFixed(2),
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
	if err := g.paypalCall(ctx, http.MethodPost, "/v2/checkout/orders", payload, &out); err != nil {
		return "", err
	}
	for _, l := range out.Links {
		if l.Rel == "approve" || l.Rel == "payer-action" {
			return l.HRef, nil
		}
	}
	return "", fmt.Errorf("paypal: order created but no approve link returned")
}

// HandleWebhook verifies the PayPal webhook signature via
// POST /v1/notifications/verify-webhook-signature, then normalizes the event.
func (g *PaypalGateway) HandleWebhook(ctx context.Context, payload []byte, headers http.Header) (paygate.OrderResult, error) {
	transmissionID := headers.Get("Paypal-Transmission-Id")
	if transmissionID == "" {
		transmissionID = headers.Get("PAYPAL-TRANSMISSION-ID")
	}
	if transmissionID == "" {
		return paygate.OrderResult{}, fmt.Errorf("paypal: missing PayPal webhook headers")
	}
	if g.webhookID == "" {
		return paygate.OrderResult{}, fmt.Errorf("paypal: webhook_id not configured")
	}

	// 1. Server-side signature verification.
	verify := map[string]string{
		"auth_algo":         headers.Get("Paypal-Auth-Algo"),
		"cert_url":          headers.Get("Paypal-Cert-Url"),
		"transmission_id":   transmissionID,
		"transmission_sig":  headers.Get("Paypal-Transmission-Sig"),
		"transmission_time": headers.Get("Paypal-Transmission-Time"),
		"webhook_id":        g.webhookID,
		"webhook_event":     string(payload),
	}
	var verdict struct {
		VerificationStatus string `json:"verification_status"`
	}
	if err := g.paypalCall(ctx, http.MethodPost, "/v1/notifications/verify-webhook-signature", verify, &verdict); err != nil {
		return paygate.OrderResult{}, fmt.Errorf("paypal: verify webhook: %w", err)
	}
	if verdict.VerificationStatus != "SUCCESS" {
		return paygate.OrderResult{}, fmt.Errorf("paypal: webhook signature verification failed (%s)", verdict.VerificationStatus)
	}

	// 2. Parse the event.
	var event struct {
		EventType string `json:"event_type"`
		Resource  struct {
			ID                string `json:"id"`
			SupplementaryData struct {
				RelatedIds struct {
					OrderID string `json:"order_id"`
				} `json:"related_ids"`
			} `json:"supplementary_data"`
			PurchaseUnits []struct {
				ReferenceID string `json:"reference_id"`
			} `json:"purchase_units"`
		} `json:"resource"`
	}
	if err := json.Unmarshal(payload, &event); err != nil {
		return paygate.OrderResult{}, fmt.Errorf("paypal: invalid webhook payload: %w", err)
	}

	orderID := event.Resource.SupplementaryData.RelatedIds.OrderID
	if orderID == "" && len(event.Resource.PurchaseUnits) > 0 {
		orderID = event.Resource.PurchaseUnits[0].ReferenceID
	}

	status := paygate.StatusPending
	switch event.EventType {
	case "CHECKOUT.ORDER.APPROVED", "PAYMENT.CAPTURE.COMPLETED", "CHECKOUT.ORDER.COMPLETED":
		status = paygate.StatusSucceeded
	case "PAYMENT.CAPTURE.DENIED", "CHECKOUT.ORDER.VOIDED", "PAYMENT.CAPTURE.DECLINED":
		status = paygate.StatusFailed
	case "PAYMENT.CAPTURE.REFUNDED", "PAYMENT.CAPTURE.REVERSED":
		status = paygate.StatusRefunded
	}

	return paygate.OrderResult{
		OrderID:       orderID,
		PaymentStatus: status,
		TransactionID: event.Resource.ID,
		RawResponse:   payload,
	}, nil
}

// Refund captures (if needed) and refunds a PayPal paygate.
// finds the capture id, POSTs /v2/payments/captures/{id}/refund.
func (g *PaypalGateway) Refund(ctx context.Context, order paygate.Order, amount decimal.Decimal) error {
	if g.clientID == "" || g.clientSecret == "" {
		return fmt.Errorf("paypal: client_id and client_secret required")
	}
	captureID := order.TransactionID
	if captureID == "" {
		// Resolve via the order: /v2/checkout/orders/{id} → purchase_units[0].payments.captures[0].id
		var ord struct {
			Status        string `json:"status"`
			PurchaseUnits []struct {
				Payments struct {
					Captures []struct {
						ID     string `json:"id"`
						Status string `json:"status"`
					} `json:"captures"`
					Authorizations []struct {
						ID     string `json:"id"`
						Status string `json:"status"`
					} `json:"authorizations"`
				} `json:"payments"`
			} `json:"purchase_units"`
		}
		if err := g.paypalCall(ctx, http.MethodGet, "/v2/checkout/orders/"+url.PathEscape(order.OrderID), nil, &ord); err != nil {
			return err
		}
		for _, pu := range ord.PurchaseUnits {
			for _, c := range pu.Payments.Captures {
				captureID = c.ID
			}
			if captureID == "" {
				// Authorized but not captured: capture first, then refund.
				for _, a := range pu.Payments.Authorizations {
					var cap struct {
						ID string `json:"id"`
					}
					if err := g.paypalCall(ctx, http.MethodPost,
						"/v2/payments/authorizations/"+a.ID+"/capture", map[string]any{}, &cap); err == nil && cap.ID != "" {
						captureID = cap.ID
					}
				}
			}
		}
	}
	if captureID == "" {
		return fmt.Errorf("paypal: no capture found for order %s", order.OrderID)
	}

	payload := map[string]any{}
	if amount.GreaterThan(decimal.Zero) {
		payload["amount"] = map[string]string{
			"currency_code": order.Currency,
			"value":         amount.StringFixed(2),
		}
	}
	var out struct {
		ID     string `json:"id"`
		Status string `json:"status"`
	}
	if err := g.paypalCall(ctx, http.MethodPost,
		"/v2/payments/captures/"+url.PathEscape(captureID)+"/refund", payload, &out); err != nil {
		return err
	}
	return nil
}

func init() {
	paygate.DefaultRegistry().Register(NewPaypal(nil))
	paygate.RegisterFactory("paypal", NewPaypal)
}
