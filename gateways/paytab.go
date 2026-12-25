package gateways

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"

	"github.com/shopspring/decimal"

	"github.com/mrmhthegreat/paygate"
)

// ============================================================
// PayTabs (Middle East)
// HTTP client only — no vendor SDK.
// ============================================================

// PaytabGateway implements paygate.PaymentGateway for PayTabs.
type PaytabGateway struct {
	profileID string
	serverKey string
	region    string // "ARE", "SAU", "OMN", "JOR", "EGY", "GLOBAL"
}

// NewPaytab constructs a PaytabGateway from the merchant's stored settings.
//
// Settings keys:
//
//	profile_id  — PayTabs profile ID
//	server_key  — PayTabs server key (Authorization header + callback HMAC)
//	region      — PayTabs region ("ARE", "SAU", "OMN", "JOR", "EGY", "GLOBAL")
func NewPaytab(settings map[string]string) paygate.PaymentGateway {
	g := &PaytabGateway{region: "global"}
	if settings != nil {
		g.profileID = settings["profile_id"]
		g.serverKey = settings["server_key"]
		if r := settings["region"]; r != "" {
			g.region = r
		}
	}
	return g
}

func (g *PaytabGateway) Name() string { return "paytab" }

var paytabAPIBases = map[string]string{
	"ARE":    "https://secure.paytabs.com",
	"SAU":    "https://secure.paytabs.sa",
	"OMN":    "https://secure-oman.paytabs.com",
	"JOR":    "https://secure-jordan.paytabs.com",
	"EGY":    "https://secure-egypt.paytabs.com",
	"GLOBAL": "https://secure-global.paytabs.com",
}

func (g *PaytabGateway) hostFor() string {
	if base, ok := paytabAPIBases[strings.ToUpper(strings.TrimSpace(g.region))]; ok {
		return base
	}
	return paytabAPIBases["GLOBAL"]
}

// paytabProfileID returns the profile id as a number when it is one.
func (g *PaytabGateway) paytabProfileID() any {
	if n, err := strconv.Atoi(strings.TrimSpace(g.profileID)); err == nil {
		return n
	}
	return g.profileID
}

// paytabCall POSTs a JSON document to a PayTabs endpoint with the server key
// key, no Bearer prefix) and decodes the JSON reply into out.
func (g *PaytabGateway) paytabCall(ctx context.Context, path string, payload map[string]any, out any) error {
	body, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, g.hostFor()+"/"+path, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", g.serverKey)
	resp, err := doHTTP(req)
	if err != nil {
		return fmt.Errorf("paytab: http: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode >= 400 {
		return fmt.Errorf("paytab: API returned %s: %s", resp.Status, truncate(string(respBody), 300))
	}
	if out != nil && len(respBody) > 0 {
		if err := json.Unmarshal(respBody, out); err != nil {
			return fmt.Errorf("paytab: decode response: %w", err)
		}
	}
	return nil
}

// paytabResult is PayTabs' standard payment_result block.
type paytabResult struct {
	ResponseStatus  string `json:"response_status"`
	ResponseMessage string `json:"response_message"`
}

// CreateCheckout creates a PayTabs hosted payment page and returns its URL.
//
// {profile_id, tran_type: "sale", tran_class: "ecom", cart_id, cart_currency,
// cart_amount, cart_description, payment_methods: ["all"], customer_details,
// hide_shipping: true, paypage_lang: "en", framed, return, callback,
// riding in the return URL; we send the order id so the callback can be mapped
// "plan payment" when available.
func (g *PaytabGateway) CreateCheckout(ctx context.Context, order paygate.Order) (string, error) {
	if g.profileID == "" || g.serverKey == "" {
		return "", fmt.Errorf("paytab: profile_id and server_key required")
	}
	if order.Amount.LessThanOrEqual(decimal.Zero) {
		return "", fmt.Errorf("paytab: amount must be positive")
	}

	returnURL := order.RedirectURL
	if returnURL == "" {
		returnURL = order.WebhookURL
	}
	callbackURL := order.WebhookURL
	if callbackURL == "" {
		callbackURL = returnURL
	}
	description := order.Description
	if description == "" {
		description = "plan payment"
	}

	payload := map[string]any{
		"profile_id":           g.paytabProfileID(),
		"tran_type":            "sale",
		"tran_class":           "ecom",
		"cart_id":              order.OrderID,
		"cart_currency":        order.Currency,
		"cart_amount":          jsonAmount(order.Amount),
		"cart_description":     description,
		"payment_methods":      []string{"all"},
		"hide_shipping":        true,
		"paypage_lang":         "en",
		"framed":               false,
		"framed_return_parent": false,
		"framed_return_top":    false,
		"return":               returnURL,
		"callback":             callbackURL,
		"plugin_info": map[string]any{
			"cart_name":      "paygate",
			"cart_version":   "1",
			"plugin_version": "1.0.0",
		},
	}

	// PayTabs validates these when present, so send only what is known.
	customer := map[string]string{}
	for k, v := range map[string]string{
		"name": order.CustomerName, "email": order.CustomerEmail, "phone": order.CustomerPhone,
	} {
		if v != "" {
			customer[k] = v
		}
	}
	if len(customer) > 0 {
		payload["customer_details"] = customer
	}

	var out struct {
		TranRef     string `json:"tran_ref"`
		RedirectURL string `json:"redirect_url"`
		Message     string `json:"message"`
	}
	if err := g.paytabCall(ctx, "payment/request", payload, &out); err != nil {
		return "", err
	}
	if out.RedirectURL == "" {
		msg := out.Message
		if msg == "" {
			msg = "payment page creation failed"
		}
		return "", fmt.Errorf("paytab: %s", msg)
	}
	return out.RedirectURL, nil
}

// HandleWebhook parses the PayTabs callback, verifies its signature and
// re-fetches the transaction status from the query API.
//
// re-queries POST payment/query with {profile_id, tran_ref} and maps
// payment_result.response_status: "A" (+ "Authorised") → success,
// "C" (+ "Cancelled") → failed. The callback signature (hex HMAC-SHA256 over
// when a signature field is present.
func (g *PaytabGateway) HandleWebhook(ctx context.Context, payload []byte, headers http.Header) (paygate.OrderResult, error) {
	if g.serverKey == "" {
		return paygate.OrderResult{}, fmt.Errorf("paytab: server_key required")
	}

	// PayTabs posts JSON to the callback URL; a browser return redirect is a
	// query string. Accept both.
	flat := map[string]string{}
	var raw map[string]any
	jsonErr := json.Unmarshal(payload, &raw)
	if jsonErr == nil {
		g.paytabFlatten("", raw, flat)
	} else if vals, qerr := url.ParseQuery(string(payload)); qerr == nil {
		for k, vs := range vals {
			if len(vs) > 0 {
				flat[k] = vs[0]
			}
		}
	} else {
		return paygate.OrderResult{}, fmt.Errorf("paytab: invalid callback payload: %w", jsonErr)
	}

	signature := flat["signature"]
	delete(flat, "signature")
	if signature != "" && !g.paytabVerifyCallbackSignature(flat, signature) {
		return paygate.OrderResult{}, fmt.Errorf("paytab: callback signature mismatch")
	}

	tranRef := flat["tran_ref"]
	if tranRef == "" {
		return paygate.OrderResult{}, fmt.Errorf("paytab: tran_ref missing in callback")
	}

	var out struct {
		PaymentResult *paytabResult `json:"payment_result"`
		CartID        string        `json:"cart_id"`
		TranType      string        `json:"tran_type"`
		Message       string        `json:"message"`
	}
	query := map[string]any{
		"profile_id": g.paytabProfileID(),
		"tran_ref":   tranRef,
	}
	if err := g.paytabCall(ctx, "payment/query", query, &out); err != nil {
		return paygate.OrderResult{}, err
	}
	if out.PaymentResult == nil {
		msg := out.Message
		if msg == "" {
			msg = "oops Something went wrong!" // error bucket
		}
		return paygate.OrderResult{}, fmt.Errorf("paytab: %s", msg)
	}

	// response_status is authoritative (PayTabs pairs it with the message).
	status := paygate.StatusFailed
	switch out.PaymentResult.ResponseStatus {
	case "A":
		status = paygate.StatusSucceeded
		if strings.EqualFold(out.TranType, "refund") {
			status = paygate.StatusRefunded
		}
	case "H", "P":
		status = paygate.StatusPending
	}
	// Only the API's cart id counts; the one in the callback is unverified.
	if out.CartID == "" {
		return paygate.OrderResult{}, fmt.Errorf("paytab: cart_id missing in query response")
	}

	return paygate.OrderResult{
		OrderID:       out.CartID,
		PaymentStatus: status,
		TransactionID: tranRef,
		RawResponse:   payload,
	}, nil
}

// Refund issues a PayTabs refund via the follow-up request API.
//
// to payment/request: {profile_id, tran_type: "refund", tran_class: "ecom",
// re-queries the transaction to distinguish full/partial refunds; here the
// payment_result.response_status == "A" of the refund call decides success.
func (g *PaytabGateway) Refund(ctx context.Context, order paygate.Order, amount decimal.Decimal) error {
	if g.profileID == "" || g.serverKey == "" {
		return fmt.Errorf("paytab: profile_id and server_key required")
	}
	if amount.LessThanOrEqual(decimal.Zero) {
		return fmt.Errorf("paytab: refund amount must be positive")
	}
	tranRef := order.TransactionID
	if tranRef == "" {
		return fmt.Errorf("paytab: no tran_ref known for order %s", order.OrderID)
	}
	payload := map[string]any{
		"profile_id":       g.paytabProfileID(),
		"tran_type":        "refund",
		"tran_class":       "ecom",
		"cart_id":          order.OrderID,
		"cart_currency":    order.Currency,
		"cart_amount":      jsonAmount(amount),
		"cart_description": "refund",
		"tran_ref":         tranRef,
	}

	var out struct {
		PaymentResult *paytabResult `json:"payment_result"`
		Message       string        `json:"message"`
	}
	if err := g.paytabCall(ctx, "payment/request", payload, &out); err != nil {
		return err
	}
	if out.PaymentResult == nil || out.PaymentResult.ResponseStatus != "A" {
		msg := out.Message
		if out.PaymentResult != nil && out.PaymentResult.ResponseMessage != "" {
			msg = out.PaymentResult.ResponseMessage
		}
		if msg == "" {
			msg = "refund failed"
		}
		return fmt.Errorf("paytab: %s", msg)
	}
	return nil
}

// paytabFlatten turns nested JSON into PHP-style keys such as
// "payment_result[response_status]", the form PayTabs signs.
func (g *PaytabGateway) paytabFlatten(prefix string, v any, out map[string]string) {
	switch t := v.(type) {
	case map[string]any:
		keys := make([]string, 0, len(t))
		for k := range t {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			key := k
			if prefix != "" {
				key = prefix + "[" + k + "]"
			}
			g.paytabFlatten(key, t[k], out)
		}
	case string:
		if prefix != "" && t != "" {
			out[prefix] = t
		}
	case float64:
		if prefix != "" {
			out[prefix] = strconv.FormatFloat(t, 'f', -1, 64)
		}
	case bool:
		if prefix != "" && t {
			out[prefix] = "1"
		}
	}
}

// paytabVerifyCallbackSignature checks the signature of a browser return:
// HMAC-SHA256 with the server key over the sorted, url-encoded, non-empty fields.
func (g *PaytabGateway) paytabVerifyCallbackSignature(flat map[string]string, signature string) bool {
	keys := make([]string, 0, len(flat))
	for k, v := range flat {
		if v == "" { // drop empty values
			continue
		}
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, url.QueryEscape(k)+"="+url.QueryEscape(flat[k]))
	}
	mac := hmac.New(sha256.New, []byte(g.serverKey))
	mac.Write([]byte(strings.Join(parts, "&")))
	expected := hex.EncodeToString(mac.Sum(nil))
	return hmac.Equal([]byte(expected), []byte(signature))
}

func init() {
	paygate.DefaultRegistry().Register(NewPaytab(nil))
	paygate.RegisterFactory("paytab", NewPaytab)
}
