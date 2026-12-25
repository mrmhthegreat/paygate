package gateways

import (
	"context"
	"crypto/hmac"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/shopspring/decimal"

	"github.com/mrmhthegreat/paygate"
)

// ============================================================
// Easebuzz (India)
// HTTP client only — no vendor SDK.
// ============================================================

// EasebuzzGateway implements paygate.PaymentGateway for Easebuzz.
type EasebuzzGateway struct {
	key  string // merchant key
	salt string // merchant salt
	mode string // "sandbox" or "live"
}

// NewEasebuzz constructs an EasebuzzGateway from the merchant's stored settings.
//
// Settings keys:
//
//	key      — Easebuzz merchant key
//	salt     — Easebuzz merchant salt
//	mode     — "sandbox" or "live"
func NewEasebuzz(settings map[string]string) paygate.PaymentGateway {
	g := &EasebuzzGateway{mode: "sandbox"}
	if settings != nil {
		g.key = settings["key"]
		g.salt = settings["salt"]
		if m := settings["mode"]; m != "" {
			g.mode = m
		}
	}
	return g
}

func (g *EasebuzzGateway) Name() string { return "easebuzz" }

// easebuzzLiveAPIBase / easebuzzSandboxAPIBase are overridable for tests.
var (
	easebuzzLiveAPIBase    = "https://pay.easebuzz.in"
	easebuzzSandboxAPIBase = "https://testpay.easebuzz.in"

	easebuzzLiveDashboard    = "https://dashboard.easebuzz.in"
	easebuzzSandboxDashboard = "https://testdashboard.easebuzz.in"
)

// easebuzzBase picks the portal host for the configured mode.
func (g *EasebuzzGateway) easebuzzBase() string {
	if g.mode == "live" {
		return easebuzzLiveAPIBase
	}
	return easebuzzSandboxAPIBase
}

// easebuzzRequestHash signs a payment request:
// sha512(key|txnid|amount|productinfo|firstname|email|udf1|...|udf10|salt).
// The adapter leaves the udf fields empty.
func easebuzzRequestHash(key, txnid, amount, productinfo, firstname, email, salt string) string {
	parts := make([]string, 0, 17)
	parts = append(parts, key, txnid, amount, productinfo, firstname, email)
	for i := 0; i < 10; i++ {
		parts = append(parts, "") // udf1..udf10
	}
	parts = append(parts, salt)
	sum := sha512.Sum512([]byte(strings.Join(parts, "|")))
	return hex.EncodeToString(sum[:])
}

// easebuzzResponseHash ports Easebuzz's documented response (reverse) hash:
// sha512 over "salt|status|udf10|...|udf1|email|firstname|productinfo|amount|
// txnid|key", the request hash in reverse.
func easebuzzResponseHash(salt, key string, form url.Values) string {
	udfs := make([]string, 0, 10)
	for i := 10; i >= 1; i-- {
		udfs = append(udfs, form.Get("udf"+strconv.Itoa(i)))
	}
	parts := make([]string, 0, 18)
	parts = append(parts, salt, form.Get("status"))
	parts = append(parts, udfs...)
	parts = append(parts,
		form.Get("email"),
		form.Get("firstname"),
		form.Get("productinfo"),
		form.Get("amount"),
		form.Get("txnid"),
		key,
	)
	sum := sha512.Sum512([]byte(strings.Join(parts, "|")))
	return hex.EncodeToString(sum[:])
}

// easebuzzPost posts a form-encoded request and decodes the JSON reply.
func (g *EasebuzzGateway) easebuzzPost(ctx context.Context, reqURL string, form url.Values, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, reqURL, strings.NewReader(form.Encode()))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := doHTTP(req)
	if err != nil {
		return fmt.Errorf("easebuzz: http: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("easebuzz: API returned %s: %s", resp.Status, truncate(string(respBody), 300))
	}
	if out != nil && len(respBody) > 0 {
		if err := json.Unmarshal(respBody, out); err != nil {
			return fmt.Errorf("easebuzz: decode response: %w", err)
		}
	}
	return nil
}

func easebuzzOK(raw json.RawMessage) bool {
	return raw != nil && strings.Trim(string(raw), `"`) == "1"
}

// CreateCheckout initiates an Easebuzz payment link and returns the hosted
// payment page URL.
// (form-encoded, key + hash); on status 1 the customer is redirected to
// {base}/pay/{data}.
func (g *EasebuzzGateway) CreateCheckout(ctx context.Context, order paygate.Order) (string, error) {
	if g.key == "" || g.salt == "" {
		return "", fmt.Errorf("easebuzz: key and salt required")
	}
	if order.Amount.LessThanOrEqual(decimal.Zero) {
		return "", fmt.Errorf("easebuzz: amount must be positive")
	}

	amount := order.Amount.Round(2).StringFixed(2)
	productinfo := order.Description
	if productinfo == "" {
		productinfo = "Payment"
	}
	firstname := order.CustomerName
	if firstname == "" {
		firstname = "Customer"
	}

	// Easebuzz requires a phone number.
	if order.CustomerPhone == "" {
		return "", fmt.Errorf("easebuzz: customer phone required")
	}
	callback := firstNonEmpty(order.WebhookURL, order.RedirectURL)

	form := url.Values{}
	form.Set("key", g.key)
	form.Set("txnid", order.OrderID)
	form.Set("amount", amount)
	form.Set("firstname", firstname)
	form.Set("email", order.CustomerEmail)
	form.Set("phone", order.CustomerPhone)
	form.Set("productinfo", productinfo)
	form.Set("surl", callback)
	form.Set("furl", callback)
	for i := 1; i <= 5; i++ {
		form.Set("udf"+strconv.Itoa(i), "") // the API expects udf1..udf5, empty is allowed
	}
	for _, f := range []string{"address1", "address2", "city", "state", "country", "zipcode"} {
		form.Set(f, "") // the API expects these fields, empty is allowed
	}
	form.Set("hash", easebuzzRequestHash(g.key, order.OrderID, amount, productinfo, firstname, order.CustomerEmail, g.salt))

	var out struct {
		Status json.RawMessage `json:"status"`
		Data   json.RawMessage `json:"data"`
		Msg    string          `json:"msg"`
	}
	if err := g.easebuzzPost(ctx, g.easebuzzBase()+"/payment/initiateLink", form, &out); err != nil {
		return "", err
	}
	if !easebuzzOK(out.Status) {
		msg := strings.Trim(string(out.Data), `"`)
		if msg == "" {
			msg = out.Msg
		}
		if msg == "" {
			msg = "payment initiation failed"
		}
		return "", fmt.Errorf("easebuzz: %s", truncate(msg, 300))
	}
	accessKey := strings.Trim(string(out.Data), `"`)
	if accessKey == "" {
		return "", fmt.Errorf("easebuzz: access key missing in initiate response")
	}
	return g.easebuzzBase() + "/pay/" + accessKey, nil
}

// HandleWebhook verifies the reverse hash of the form that Easebuzz posts
// through the customer's browser, and to the webhook set in its dashboard.
func (g *EasebuzzGateway) HandleWebhook(ctx context.Context, payload []byte, headers http.Header) (paygate.OrderResult, error) {
	if g.salt == "" {
		return paygate.OrderResult{}, fmt.Errorf("easebuzz: salt required for signature verification")
	}
	form, err := url.ParseQuery(string(payload))
	if err != nil {
		return paygate.OrderResult{}, fmt.Errorf("easebuzz: invalid callback payload: %w", err)
	}

	expected := easebuzzResponseHash(g.salt, g.key, form)
	if !hmac.Equal([]byte(expected), []byte(strings.ToLower(form.Get("hash")))) {
		return paygate.OrderResult{}, fmt.Errorf("easebuzz: response hash missing or wrong")
	}

	status := paygate.StatusFailed
	switch form.Get("status") {
	case "success":
		status = paygate.StatusSucceeded
	case "pending", "initiated", "preinitiated":
		status = paygate.StatusPending
	}
	return paygate.OrderResult{
		OrderID:       form.Get("txnid"),
		PaymentStatus: status,
		TransactionID: form.Get("easepay_id"),
		RawResponse:   payload,
	}, nil
}

// Refund uses Easebuzz's refund API v2:
//
//	POST {dashboard}/transaction/v2/refund
//	hash = sha512(key|merchant_refund_id|easebuzz_id|refund_amount|salt)
//
// order.TransactionID must be the easepay_id from the webhook result.
func (g *EasebuzzGateway) Refund(ctx context.Context, order paygate.Order, amount decimal.Decimal) error {
	if g.key == "" || g.salt == "" {
		return fmt.Errorf("easebuzz: key and salt required")
	}
	if order.TransactionID == "" {
		return fmt.Errorf("easebuzz: no transaction id known for order %s", order.OrderID)
	}
	if amount.LessThanOrEqual(decimal.Zero) {
		return fmt.Errorf("easebuzz: refund amount must be positive")
	}
	refundID := "R" + randomHex(10)
	refundAmount := amount.StringFixed(2)
	sum := sha512.Sum512([]byte(strings.Join(
		[]string{g.key, refundID, order.TransactionID, refundAmount, g.salt}, "|")))
	form := url.Values{}
	form.Set("key", g.key)
	form.Set("merchant_refund_id", refundID)
	form.Set("easebuzz_id", order.TransactionID)
	form.Set("refund_amount", refundAmount)
	form.Set("hash", hex.EncodeToString(sum[:]))

	host := easebuzzSandboxDashboard
	if g.mode == "live" {
		host = easebuzzLiveDashboard
	}
	var out struct {
		Status json.RawMessage `json:"status"`
		Reason string          `json:"reason"`
	}
	if err := g.easebuzzPost(ctx, host+"/transaction/v2/refund", form, &out); err != nil {
		return err
	}
	if s := strings.Trim(string(out.Status), `"`); s != "true" && s != "1" {
		return fmt.Errorf("easebuzz: refund refused: %s", truncate(firstNonEmpty(out.Reason, "no reason given"), 300))
	}
	return nil
}

func init() {
	paygate.DefaultRegistry().Register(NewEasebuzz(nil))
	paygate.RegisterFactory("easebuzz", NewEasebuzz)
}
