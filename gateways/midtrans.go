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
	"strconv"
	"strings"
	"time"

	"github.com/shopspring/decimal"

	"github.com/paygate-go/paygate"
)

// ============================================================
// Midtrans (Indonesia)
// HTTP client only — Snap API for checkout (Basic auth with the server
// key) and the Core API for status lookups / refunds.
// ============================================================

// MidtransGateway implements paygate.PaymentGateway for Midtrans.
type MidtransGateway struct {
	serverKey string // signs API requests + webhook signature verification
	clientKey string // Snap frontend key (unused server-side)
	mode      string // "sandbox" or "live"
}

// New constructs a MidtransGateway from the merchant's stored settings.
//
// Settings keys:
//
//	server_key  — Midtrans server key (signs requests + webhooks)
//	client_key  — Midtrans client key (Snap frontend)
//
//
//	enabled     — "1" / "0"
func NewMidtrans(settings map[string]string) paygate.PaymentGateway {
	g := &MidtransGateway{mode: "sandbox"}
	if settings != nil {
		g.serverKey = settings["server_key"]
		g.clientKey = settings["client_key"]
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
func (g *MidtransGateway) midtransCall(ctx context.Context, method, reqURL string, body any, out any) error {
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
	req.Header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(g.serverKey+":")))
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Accept", "application/json")
	resp, err := sharedHTTPClient.Do(req)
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
	gross := order.Amount.Mul(decimal.NewFromInt(100))
	grossF, _ := gross.Float64()
	description := order.Description
	if description == "" {
		description = "Payment"
	}
	// (paygate.midtrans.status?order_id=..&return_type=..); this adapter has
	// a single redirect URL and uses it for all three.
	callbacks := map[string]any{
		"finish":   order.RedirectURL,
		"unfinish": order.RedirectURL,
		"error":    order.RedirectURL,
	}

	body := map[string]any{
		"transaction_details": map[string]any{
			"order_id":     order.OrderID,
			"gross_amount": grossF,
			"currency":     currency,
		},
		"customer_details": map[string]any{
			"first_name": order.CustomerName,
			"email":      order.CustomerEmail,
		},
		"item_details": []any{map[string]any{
			"id":       order.OrderID,
			"price":    grossF,
			"quantity": 1,
			"name":     description,
		}},
		"callbacks": callbacks,
	}

	var out struct {
		Token         string   `json:"token"`
		RedirectURL   string   `json:"redirect_url"`
		ErrorMessages []string `json:"error_messages"`
	}
	if err := g.midtransCall(ctx, http.MethodPost, g.midtransSnapHost()+"/snap/v1/transactions", body, &out); err != nil {
		return "", err
	}
	if len(out.ErrorMessages) > 0 {
		return "", fmt.Errorf("midtrans: %s", out.ErrorMessages[0])
	}
	if out.RedirectURL != "" {
		return out.RedirectURL, nil
	}
	if out.Token != "" {
		return g.midtransSnapHost() + "/snap/v2/v1/pay?token=" + url.QueryEscape(out.Token), nil
	}
	return "", fmt.Errorf("midtrans: token/redirect_url missing in Snap response")
}

// midtransNotification is the JSON (or form) subset the notification carries.
type midtransNotification struct {
	OrderID           string `json:"order_id"`
	StatusCode        string `json:"status_code"`
	GrossAmount       any    `json:"gross_amount"`
	TransactionStatus string `json:"transaction_status"`
	TransactionID     string `json:"transaction_id"`
	SignatureKey      string `json:"signature_key"`
	FraudStatus       string `json:"fraud_status"`
}

// string-concatenate it (JSON string kept verbatim, number formatted).
func midtransGrossAmountString(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case float64:
		return strconv.FormatFloat(x, 'f', -1, 64)
	case json.Number:
		return x.String()
	default:
		return ""
	}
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
			midtransGrossAmountString(notif.GrossAmount), notif.SignatureKey) {
			return paygate.OrderResult{}, fmt.Errorf("midtrans: signature mismatch")
		}
		return paygate.OrderResult{
			OrderID:       notif.OrderID,
			PaymentStatus: midtransMapStatus(notif.TransactionStatus),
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
	if sig := vals.Get("signature_key"); sig != "" {
		if !g.midtransVerifySignature(orderID, vals.Get("status_code"), vals.Get("gross_amount"), sig) {
			return paygate.OrderResult{}, fmt.Errorf("midtrans: signature mismatch")
		}
	}
	if txnStatus := vals.Get("transaction_status"); txnStatus != "" {
		return paygate.OrderResult{
			OrderID:       orderID,
			PaymentStatus: midtransMapStatus(txnStatus),
			TransactionID: vals.Get("transaction_id"),
			RawResponse:   payload,
		}, nil
	}

	// controller does (GET /v2/{order_id}/status).
	var status midtransNotification
	if err := g.midtransCall(ctx, http.MethodGet,
		g.midtransCoreHost()+"/v2/"+url.PathEscape(orderID)+"/status", nil, &status); err != nil {
		return paygate.OrderResult{}, err
	}
	if status.OrderID == "" {
		return paygate.OrderResult{}, fmt.Errorf("midtrans: invalid transaction status response")
	}
	return paygate.OrderResult{
		OrderID:       status.OrderID,
		PaymentStatus: midtransMapStatus(status.TransactionStatus),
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
	case "deny", "cancel", "expire":
		return paygate.StatusFailed
	default: // pending, ...
		return paygate.StatusPending
	}
}

// method for Midtrans; implemented from the public REST API:
//
//	full refund    → POST /v2/{order_id}/refund            {refund_key}
//	partial refund → POST /v2/{order_id}/refund/online/direct
//	                                                 {refund_key, refund_amount}
//
// Both use Basic auth with the server key.
func (g *MidtransGateway) Refund(ctx context.Context, order paygate.Order, amount decimal.Decimal) error {
	if g.serverKey == "" {
		return fmt.Errorf("midtrans: server_key required")
	}
	if order.OrderID == "" {
		return fmt.Errorf("midtrans: order_id required for refund")
	}

	refundKey := order.OrderID + "-refund-" + strconv.FormatInt(time.Now().Unix(), 10)
	reqURL := g.midtransCoreHost() + "/v2/" + url.PathEscape(order.OrderID) + "/refund"
	body := map[string]any{"refund_key": refundKey}
	if amount.GreaterThan(decimal.Zero) {
		// Partial refund: /refund/online/direct with refund_amount
		// same subunit).
		refundAmount := amount.Mul(decimal.NewFromInt(100))
		f, _ := refundAmount.Float64()
		reqURL += "/online/direct"
		body["refund_amount"] = f
	}

	var out struct {
		ResponseCode    string `json:"response_code"`
		ResponseMessage string `json:"response_message"`
		RefundKey       string `json:"refund_key"`
	}
	if err := g.midtransCall(ctx, http.MethodPost, reqURL, body, &out); err != nil {
		return err
	}
	if out.ResponseCode != "" && !strings.HasPrefix(out.ResponseCode, "2") {
		return fmt.Errorf("midtrans: refund failed: %s", out.ResponseMessage)
	}
	return nil
}

func init() {
	paygate.DefaultRegistry().Register(NewMidtrans(nil))
	paygate.RegisterFactory("midtrans", NewMidtrans)
}
