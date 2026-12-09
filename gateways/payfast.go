package gateways

import (
	"context"
	"crypto/md5"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"html"
	"net/http"
	"net/url"
	"strings"

	"github.com/shopspring/decimal"

	"github.com/paygate-go/paygate"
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

// New constructs a PayfastGateway from the merchant's stored settings.
//
// Settings keys:
//
//	merchant_id   — PayFast merchant ID
//	merchant_key  — PayFast merchant key
//	passphrase    — PayFast passphrase (optional, secures the signature)
//	mode          — "sandbox" or "live"
//	enabled       — "1" / "0"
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

// live → www.payfast.co.za, else sandbox).
func (g *PayfastGateway) payfastBase() string {
	if g.mode == "live" {
		return payfastLiveBase
	}
	return payfastSandboxBase
}

// payfastField is one ordered form field. PayFast's signature is computed over
// the fields in the order they are sent/received, so the
// slice preserves that order.
type payfastField struct {
	key   string
	value string
}

// key=urlencode(trim(value)) for every non-empty value (skipping the
// "signature" field itself), join with "&", append "&passphrase=..." when a
// setting key exists but is blank; we follow PayFast's canonical rule and only
// include a non-empty passphrase (sandbox never validates, live does).
func payfastSignature(fields []payfastField, passphrase string) string {
	var b strings.Builder
	for _, f := range fields {
		if f.key == "signature" || f.value == "" {
			continue
		}
		if b.Len() > 0 {
			b.WriteByte('&')
		}
		b.WriteString(f.key)
		b.WriteByte('=')
		b.WriteString(url.QueryEscape(strings.TrimSpace(f.value)))
	}
	if passphrase != "" {
		if b.Len() > 0 {
			b.WriteByte('&')
		}
		b.WriteString("passphrase=")
		b.WriteString(url.QueryEscape(strings.TrimSpace(passphrase)))
	}
	sum := md5.Sum([]byte(b.String()))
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

// '?status=' blindly; this handles URLs that already carry a query string).
func payfastWithParam(baseURL, key, value string) string {
	sep := "?"
	if strings.Contains(baseURL, "?") {
		sep = "&"
	}
	return baseURL + sep + key + "=" + url.QueryEscape(value)
}

// CreateCheckout builds the signed PayFast process form.
//
// merchant_key, return_url, cancel_url, notify_url, name_first,
// email_address, m_payment_id, amount, item_name} with
//
//	signature = md5(concat of key=urlencode(trim(val)) for non-empty values
//	             [+ passphrase])
//
// then POSTs it to {host}/eng/process and redirects the buyer to the effective
// URL. The Go interface returns a URL, so we return the same signed form as a
// data:text/html;base64 auto-submitting page (the browser POSTs it to
func (g *PayfastGateway) CreateCheckout(ctx context.Context, order paygate.Order) (string, error) {
	if g.merchantID == "" || g.merchantKey == "" {
		return "", fmt.Errorf("payfast: merchant_id and merchant_key required")
	}
	if order.Amount.LessThanOrEqual(decimal.Zero) {
		return "", fmt.Errorf("payfast: amount must be positive")
	}

	// {url}?status=success / ?status=cancel / ?status=notify.
	statusURL := order.WebhookURL
	if statusURL == "" {
		statusURL = order.RedirectURL
	}
	itemName := order.Description
	if itemName == "" {
		itemName = "item"
	}

	fields := []payfastField{
		{key: "merchant_id", value: g.merchantID},
		{key: "merchant_key", value: g.merchantKey},
		{key: "return_url", value: payfastWithParam(statusURL, "status", "success")},
		{key: "cancel_url", value: payfastWithParam(statusURL, "status", "cancel")},
		{key: "notify_url", value: payfastWithParam(statusURL, "status", "notify")},
		{key: "name_first", value: order.CustomerName},
		{key: "email_address", value: order.CustomerEmail},
		{key: "m_payment_id", value: order.OrderID},
		{key: "amount", value: order.Amount.StringFixed(2)},
		{key: "item_name", value: itemName},
	}
	signature := payfastSignature(fields, g.passphrase)
	fields = append(fields, payfastField{key: "signature", value: signature})

	var b strings.Builder
	b.WriteString(`<form id="payfast-form" action="` + html.EscapeString(g.payfastBase()+"/eng/process") + `" method="POST">`)
	for _, f := range fields {
		b.WriteString(`<input type="hidden" name="` + html.EscapeString(f.key) + `" value="` + html.EscapeString(f.value) + `">`)
	}
	b.WriteString(`</form><script>document.getElementById("payfast-form").submit();</script>`)
	return "data:text/html;base64," + base64.StdEncoding.EncodeToString([]byte(b.String())), nil
}

// HandleWebhook verifies the PayFast ITN (Instant Transaction Notification)
// signature by recomputing the md5 over the received fields.
//
// status=success return redirect; the notify POST is re-signed with
// (excluding "signature"). payment_status COMPLETE → succeeded, CANCELLED /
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
	if expected := payfastSignature(fields, g.passphrase); expected != signature {
		return paygate.OrderResult{}, fmt.Errorf("payfast: ITN signature mismatch")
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

// processed from the merchant dashboard (no public refund REST API).
func (g *PayfastGateway) Refund(ctx context.Context, order paygate.Order, amount decimal.Decimal) error {
	return fmt.Errorf("payfast: refunds not supported")
}

func init() {
	paygate.DefaultRegistry().Register(NewPayfast(nil))
	paygate.RegisterFactory("payfast", NewPayfast)
}
