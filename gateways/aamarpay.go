package gateways

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"

	"github.com/shopspring/decimal"

	"github.com/paygate-go/paygate"
)

// ============================================================
// Aamarpay (Bangladesh)
// HTTP client only — no vendor SDK.
// ============================================================

// AamarpayGateway implements paygate.PaymentGateway for Aamarpay.
type AamarpayGateway struct {
	storeID      string
	signatureKey string
	mode         string // "sandbox" or "live"
}

// NewAamarpay constructs an AamarpayGateway from the merchant's stored settings.
//
// Settings keys:
//
//	store_id      — Aamarpay store ID
//	signature_key — Aamarpay signature key
//
// mode — "sandbox" or "live"
//
//	enabled       — "1" / "0"
func NewAamarpay(settings map[string]string) paygate.PaymentGateway {
	g := &AamarpayGateway{mode: "sandbox"}
	if settings != nil {
		g.storeID = settings["store_id"]
		g.signatureKey = settings["signature_key"]
		if m := settings["mode"]; m != "" {
			g.mode = m
		}
	}
	return g
}

func (g *AamarpayGateway) Name() string { return "aamarpay" }

// aamarpaySandboxHost / aamarpayLiveHost are the API+redirect hosts per mode,
// overridable for tests.
var (
	aamarpaySandboxHost = "https://sandbox.aamarpay.com"
	aamarpayLiveHost    = "https://secure.aamarpay.com"
)

// aamarpayHost returns the gateway host for the configured mode.
func (g *AamarpayGateway) aamarpayHost() string {
	if g.mode == "live" {
		return aamarpayLiveHost
	}
	return aamarpaySandboxHost
}

// URLs).
func aamarpayCallbackURL(base, returnType string) string {
	if base == "" {
		return ""
	}
	sep := "?"
	if strings.Contains(base, "?") {
		sep = "&"
	}
	return base + sep + "return_type=" + returnType
}

// returns the checkout URL built from the returned redirect path.
//
// redirect host.
func (g *AamarpayGateway) CreateCheckout(ctx context.Context, order paygate.Order) (string, error) {
	if g.storeID == "" || g.signatureKey == "" {
		return "", fmt.Errorf("aamarpay: store_id and signature_key required")
	}
	if order.Amount.LessThanOrEqual(decimal.Zero) {
		return "", fmt.Errorf("aamarpay: amount must be positive")
	}
	host := g.aamarpayHost()

	// along as a plain form field (no hashing on the request).
	form := url.Values{}
	form.Set("store_id", g.storeID)
	form.Set("amount", order.Amount.String())
	form.Set("payment_type", "")
	form.Set("currency", order.Currency)
	form.Set("tran_id", order.OrderID)
	form.Set("cus_name", order.CustomerName)
	form.Set("cus_email", order.CustomerEmail)
	form.Set("cus_add1", "")
	form.Set("cus_add2", "")
	form.Set("cus_city", "")
	form.Set("cus_state", "")
	form.Set("cus_postcode", "")
	form.Set("cus_country", "")
	form.Set("cus_phone", "1234567890")
	form.Set("success_url", aamarpayCallbackURL(order.WebhookURL, "success"))
	form.Set("fail_url", aamarpayCallbackURL(order.WebhookURL, "fail"))
	form.Set("cancel_url", aamarpayCallbackURL(order.WebhookURL, "cancel"))
	form.Set("signature_key", g.signatureKey)
	form.Set("desc", order.Description)

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, host+"/request.php", strings.NewReader(form.Encode()))
	if err != nil {
		return "", fmt.Errorf("aamarpay: %w", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := sharedHTTPClient.Do(req)
	if err != nil {
		return "", fmt.Errorf("aamarpay: http: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode >= 400 {
		return "", fmt.Errorf("aamarpay: API returned %s: %s", resp.Status, truncate(string(body), 300))
	}

	// backslashes then quotes from the quoted redirect path.
	path := strings.TrimSpace(string(body))
	path = strings.ReplaceAll(path, "\\", "")
	path = strings.ReplaceAll(path, "\"", "")
	path = strings.Trim(strings.TrimSpace(path), "/")
	if path == "" {
		return "", fmt.Errorf("aamarpay: empty response from Aamarpay")
	}
	return host + "/" + path, nil
}

// HandleWebhook parses the form-encoded POST callback from Aamarpay.
//
// callback (fields include pay_status, mer_txnid, pg_txnid, amount) to the
// payment succeeded, fail/cancel mark it failed) and performs no signature
// verification on the callback, so neither do we (the signature_key only
// authenticates the checkout request).
func (g *AamarpayGateway) HandleWebhook(ctx context.Context, payload []byte, headers http.Header) (paygate.OrderResult, error) {
	form, err := url.ParseQuery(string(payload))
	if err != nil {
		return paygate.OrderResult{}, fmt.Errorf("aamarpay: invalid callback payload: %w", err)
	}
	orderID := form.Get("mer_txnid")
	if orderID == "" {
		return paygate.OrderResult{}, fmt.Errorf("aamarpay: missing mer_txnid in callback")
	}

	// gateway reports the same outcome in pay_status (SUCCESS/FAILED/CANCELLED),
	// which is what the POST body carries.
	status := paygate.StatusFailed
	if form.Get("return_type") == "success" || strings.EqualFold(form.Get("pay_status"), "SUCCESS") {
		status = paygate.StatusSucceeded
	}

	txnID := form.Get("pg_txnid")
	if txnID == "" {
		txnID = orderID
	}
	return paygate.OrderResult{
		OrderID:       orderID,
		PaymentStatus: status,
		TransactionID: txnID,
		RawResponse:   payload,
	}, nil
}

// Refund — Aamarpay exposes no refund API; refunds are
// processed manually from the merchant dashboard.
func (g *AamarpayGateway) Refund(ctx context.Context, order paygate.Order, amount decimal.Decimal) error {
	return fmt.Errorf("aamarpay: refunds not supported")
}

func init() {
	paygate.DefaultRegistry().Register(NewAamarpay(nil))
	paygate.RegisterFactory("aamarpay", NewAamarpay)
}
