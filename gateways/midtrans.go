package gateways

import (
	"bytes"
	"context"
	"crypto/sha512"
	"encoding/base64"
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
// Midtrans (Indonesia)
// HTTP client only — Snap API for checkout (Basic auth with the server
// key) and the Core API for status lookups / refunds.
// ============================================================

// MidtransGateway implements paygate.PaymentGateway for Midtrans.
type MidtransGateway struct {
	serverKey string // signs API requests + webhook signature verification
	mode      string // "sandbox" or "live"
}

// NewMidtrans constructs a MidtransGateway from the merchant's stored settings.
//
// Settings keys:
//
//	server_key  — Midtrans server key (signs requests + webhooks)
func NewMidtrans(settings map[string]string) paygate.PaymentGateway {
	g := &MidtransGateway{mode: "sandbox"}
	if settings != nil {
		g.serverKey = settings["server_key"]
		if m := settings["mode"]; m != "" {
			g.mode = m
		}
	}
	return g
}

func (g *MidtransGateway) Name() string { return "midtrans" }

// Midtrans hosts (Snap: app.{sandbox.}midtrans.com, Core API:
// api.{sandbox.}midtrans.com). Overridable for tests.
var (
	midtransSnapLiveBase    = "https://app.midtrans.com"
	midtransSnapSandboxBase = "https://app.sandbox.midtrans.com"
	midtransCoreLiveBase    = "https://api.midtrans.com"
	midtransCoreSandboxBase = "https://api.sandbox.midtrans.com"
)

// midtransSnapHost returns the Snap host for the configured mode.
func (g *MidtransGateway) midtransSnapHost() string {
	if g.mode == "live" {
		return midtransSnapLiveBase
	}
	return midtransSnapSandboxBase
}

// midtransCoreHost returns the Core API host for the configured mode
func (g *MidtransGateway) midtransCoreHost() string {
	if g.mode == "live" {
		return midtransCoreLiveBase
	}
	return midtransCoreSandboxBase
}

// midtransCall performs one Basic-auth JSON REST call against Midtrans
// (Authorization: Basic base64("<server_key>:")).
func (g *MidtransGateway) midtransCall(ctx context.Context, method, reqURL string, header http.Header, body any, out any) error {
	var reader io.Reader
	if body != nil {
		buf, err := json.Marshal(body)
		if err != nil {
			return fmt.Errorf("midtrans: encode request: %w", err)
		}
		reader = bytes.NewReader(buf)
	}
	req, err := http.NewRequestWithContext(ctx, method, reqURL, reader)
	if err != nil {
		return err
	}
	for k, v := range header {
		req.Header[k] = v
	}
	req.Header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(g.serverKey+":")))
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Accept", "application/json")
	resp, err := doHTTP(req)
	if err != nil {
		return fmt.Errorf("midtrans: http: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	// Core API answers 2xx-4xx with a JSON body; only treat >= 400 as error.
	if resp.StatusCode >= 400 {
		return fmt.Errorf("midtrans: API returned %s: %s", resp.Status, truncate(string(respBody), 300))
	}
	if out != nil && len(respBody) > 0 {
		if err := json.Unmarshal(respBody, out); err != nil {
			return fmt.Errorf("midtrans: decode response: %w", err)
		}
	}
	return nil
}

// midtransAmount returns whole rupiah. Midtrans does not use a subunit.
func midtransAmount(amount decimal.Decimal) int64 { return amount.Round(0).IntPart() }

// CreateCheckout creates a Midtrans Snap transaction and returns the Snap
// POST {snap}/snap/v1/transactions
// with {transaction_details, customer_details, item_details, callbacks};
func (g *MidtransGateway) CreateCheckout(ctx context.Context, order paygate.Order) (string, error) {
	if g.serverKey == "" {
		return "", fmt.Errorf("midtrans: server_key required")
	}
	if order.Amount.LessThanOrEqual(decimal.Zero) {
		return "", fmt.Errorf("midtrans: amount must be positive")
	}
	// customer first_name and email.
	if order.CustomerName == "" || order.CustomerEmail == "" {
		return "", fmt.Errorf("midtrans: customer name and email required")
	}

	currency := order.Currency
	if currency == "" {
		currency = "IDR"
	}
	gross := midtransAmount(order.Amount)
	description := order.Description
	if description == "" {
		description = "Payment"
	}
	body := map[string]any{
		"transaction_details": map[string]any{
			"order_id":     order.OrderID,
			"gross_amount": gross,
			"currency":     currency,
		},
		"customer_details": map[string]any{
			"first_name": order.CustomerName,
			"email":      order.CustomerEmail,
		},
		"item_details": []any{map[string]any{
			"id":       order.OrderID,
			"price":    gross,
			"quantity": 1,
			"name":     clip(description, 50),
		}},
	}
	if order.RedirectURL != "" {
		body["callbacks"] = map[string]string{
			"finish": order.RedirectURL, "error": order.RedirectURL,
		}
	}
	if order.CustomerPhone != "" {
		body["customer_details"].(map[string]any)["phone"] = order.CustomerPhone
	}
	var header http.Header
	if order.WebhookURL != "" {
		// Replaces the notification URL set in the dashboard.
		header = http.Header{"X-Override-Notification": {order.WebhookURL}}
	}

	var out struct {
		Token         string   `json:"token"`
		RedirectURL   string   `json:"redirect_url"`
		ErrorMessages []string `json:"error_messages"`
	}
	if err := g.midtransCall(ctx, http.MethodPost, g.midtransSnapHost()+"/snap/v1/transactions", header, body, &out); err != nil {
		return "", err
	}
	if len(out.ErrorMessages) > 0 {
		return "", fmt.Errorf("midtrans: %s", out.ErrorMessages[0])
	}
	if out.RedirectURL != "" {
		return out.RedirectURL, nil
	}
	if out.Token != "" {
		return g.midtransSnapHost() + "/snap/v4/redirection/" + url.PathEscape(out.Token), nil
	}
	return "", fmt.Errorf("midtrans: token/redirect_url missing in Snap response")
}

// midtransNotification is the JSON (or form) subset the notification carries.
type midtransNotification struct {
	OrderID           string     `json:"order_id"`
	StatusCode        string     `json:"status_code"`
	GrossAmount       flexString `json:"gross_amount"`
	TransactionStatus string     `json:"transaction_status"`
	TransactionID     string     `json:"transaction_id"`
	SignatureKey      string     `json:"signature_key"`
	FraudStatus       string     `json:"fraud_status"`
}

// status maps the notification to our status. A card payment under fraud
// review is reported as captured but is not final until someone accepts it.
func (n midtransNotification) status() string {
	if n.TransactionStatus == "capture" && n.FraudStatus == "challenge" {
		return paygate.StatusPending
	}
	return midtransMapStatus(n.TransactionStatus)
}

// HandleWebhook verifies the Midtrans notification signature and normalizes
// the transaction status. Midtrans JSON notifications carry
// signature_key = sha512(order_id + status_code + gross_amount + server_key)
// (hex). Older notifications / the Snap finish redirect arrive form-encoded;
// for those the status is re-fetched from the Core API exactly like
func (g *MidtransGateway) HandleWebhook(ctx context.Context, payload []byte, headers http.Header) (paygate.OrderResult, error) {
	if g.serverKey == "" {
		return paygate.OrderResult{}, fmt.Errorf("midtrans: server_key required")
	}

	// 1. JSON notification (the standard format).
	var notif midtransNotification
	if err := json.Unmarshal(payload, &notif); err == nil && notif.OrderID != "" {
		if notif.SignatureKey == "" {
			return paygate.OrderResult{}, fmt.Errorf("midtrans: signature_key missing in notification")
		}
		if !g.midtransVerifySignature(notif.OrderID, notif.StatusCode,
			string(notif.GrossAmount), notif.SignatureKey) {
			return paygate.OrderResult{}, fmt.Errorf("midtrans: signature mismatch")
		}
		return paygate.OrderResult{
			OrderID:       notif.OrderID,
			PaymentStatus: notif.status(),
			TransactionID: notif.TransactionID,
			RawResponse:   payload,
		}, nil
	}

	// 2. Form-encoded fallback (older notification format / Snap redirect).
	vals, err := url.ParseQuery(string(payload))
	if err != nil {
		return paygate.OrderResult{}, fmt.Errorf("midtrans: invalid notification payload: %w", err)
	}
	orderID := vals.Get("order_id")
	if orderID == "" {
		return paygate.OrderResult{}, fmt.Errorf("midtrans: order_id missing in notification payload")
	}
	// Nothing here is signed, so ask the Core API: GET /v2/{order_id}/status.
	var status midtransNotification
	if err := g.midtransCall(ctx, http.MethodGet,
		g.midtransCoreHost()+"/v2/"+url.PathEscape(orderID)+"/status", nil, nil, &status); err != nil {
		return paygate.OrderResult{}, err
	}
	if status.OrderID == "" {
		return paygate.OrderResult{}, fmt.Errorf("midtrans: invalid transaction status response")
	}
	return paygate.OrderResult{
		OrderID:       status.OrderID,
		PaymentStatus: status.status(),
		TransactionID: status.TransactionID,
		RawResponse:   payload,
	}, nil
}

// midtransVerifySignature checks signature_key =
// sha512(order_id + status_code + gross_amount + server_key) hex.
func (g *MidtransGateway) midtransVerifySignature(orderID, statusCode, grossAmount, signature string) bool {
	if orderID == "" || signature == "" {
		return false
	}
	sum := sha512.Sum512([]byte(orderID + statusCode + grossAmount + g.serverKey))
	return strings.EqualFold(hex.EncodeToString(sum[:]), signature)
}

// midtransMapStatus maps transaction_status onto our status constants.
// failed; the refund family maps to refunded.
func midtransMapStatus(txnStatus string) string {
	switch txnStatus {
	case "capture", "settlement":
		return paygate.StatusSucceeded
	case "refund", "partial_refund", "chargeback", "partial_chargeback":
		return paygate.StatusRefunded
	case "deny", "cancel", "expire", "failure":
		return paygate.StatusFailed
	default: // pending, ...
		return paygate.StatusPending
	}
}

// Refund issues a refund: POST /v2/{order_id}/refund {refund_key, amount}. A
// zero amount refunds everything.
func (g *MidtransGateway) Refund(ctx context.Context, order paygate.Order, amount decimal.Decimal) error {
	if g.serverKey == "" {
		return fmt.Errorf("midtrans: server_key required")
	}
	if order.OrderID == "" {
		return fmt.Errorf("midtrans: order_id required for refund")
	}
	body := map[string]any{"refund_key": "refund-" + randomHex(12), "reason": "refund"}
	if amount.GreaterThan(decimal.Zero) {
		body["amount"] = midtransAmount(amount)
	}
	var out struct {
		StatusCode    string `json:"status_code"`
		StatusMessage string `json:"status_message"`
	}
	if err := g.midtransCall(ctx, http.MethodPost,
		g.midtransCoreHost()+"/v2/"+url.PathEscape(order.OrderID)+"/refund", nil, body, &out); err != nil {
		return err
	}
	// Errors arrive with HTTP 200 and the real status in the body.
	if out.StatusCode != "" && !strings.HasPrefix(out.StatusCode, "2") {
		return fmt.Errorf("midtrans: refund failed: %s", out.StatusMessage)
	}
	return nil
}

func init() {
	paygate.DefaultRegistry().Register(NewMidtrans(nil))
	paygate.RegisterFactory("midtrans", NewMidtrans)
}
