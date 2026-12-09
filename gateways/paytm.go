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
	"strings"

	"github.com/shopspring/decimal"

	"github.com/paygate-go/paygate"
)

// ============================================================
// Paytm (India)
// Implements Paytm's public Payment Gateway API:
//
//	initiateTransaction: POST /theia/api/v1/initiateTransaction → txnToken
//	checkout page:       GET  /theia/api/v1/transaction?mid&orderId&txnToken
//	callback:            form-encoded POST signed with CHECKSUMHASH
//	refund:              POST /refund/api/v1/refund (Content-checksum header)
// ============================================================

// PaytmGateway implements paygate.PaymentGateway for Paytm.
type PaytmGateway struct {
	merchantID   string // PAYTM_MERCHANT_ID
	merchantKey  string // PAYTM_MERCHANT_KEY (signs requests and callbacks)
	merchantSalt string // PAYTM_MERCHANT_SALT (legacy; current API signs with the key)
	mode         string // "live" or staging ("test"/"sandbox")
	website      string // WEBSTAGING / DEFAULT
	industryType string // Retail (legacy field from the old form flow)
}

// NewPaytm constructs a PaytmGateway from the merchant's stored settings.
//
// Settings keys:
//
//	merchant_id    — Paytm merchant ID (MID)
//	merchant_key   — Paytm merchant key (signs requests)
//	merchant_salt  — Paytm merchant salt (legacy, old refund flow)
//	mode           — "live" or "test"/"sandbox" (default sandbox)
//	website        — Paytm website (WEBSTAGING / DEFAULT)
//	industry_type  — Industry type ("Retail")
//	enabled        — "1" / "0"
func NewPaytm(settings map[string]string) paygate.PaymentGateway {
	g := &PaytmGateway{mode: "sandbox", website: "WEBSTAGING", industryType: "Retail"}
	if settings != nil {
		g.merchantID = settings["merchant_id"]
		g.merchantKey = settings["merchant_key"]
		g.merchantSalt = settings["merchant_salt"]
		if m := settings["mode"]; m != "" {
			g.mode = m
		}
		if w := settings["website"]; w != "" {
			g.website = w
		}
		if it := settings["industry_type"]; it != "" {
			g.industryType = it
		}
	}
	return g
}

func (g *PaytmGateway) Name() string { return "paytm" }

// paytmLiveAPIBase and paytmStageAPIBase are the Paytm hosts, overridable for tests.
var (
	paytmLiveAPIBase  = "https://securegw.paytm.in"
	paytmStageAPIBase = "https://securegw-stage.paytm.in"
)

// hostFor returns the Paytm API host for the configured mode; anything other
// than "live" (i.e. "test"/"sandbox") targets the staging gateway.
func (g *PaytmGateway) hostFor() string {
	if g.mode == "live" {
		return paytmLiveAPIBase
	}
	return paytmStageAPIBase
}

// paytmHMAC returns base64(HMAC-SHA256(key, data)), Paytm's signing primitive.
func paytmHMAC(data, key string) string {
	mac := hmac.New(sha256.New, []byte(key))
	mac.Write([]byte(data))
	return base64.StdEncoding.EncodeToString(mac.Sum(nil))
}

// paytmChecksum signs the sorted-key JSON encoding of params; encoding/json
// marshals map keys in sorted order, matching Paytm's parameter ordering.
func paytmChecksum(params map[string]string, key string) string {
	b, err := json.Marshal(params)
	if err != nil {
		return ""
	}
	return paytmHMAC(string(b), key)
}

// paytmResultInfo is Paytm's standard result block (resultStatus S/F/U).
type paytmResultInfo struct {
	ResultStatus string `json:"resultStatus"`
	ResultCode   string `json:"resultCode"`
	ResultMsg    string `json:"resultMsg"`
}

// paytmCall posts a JSON document to a Paytm endpoint via the shared HTTP
// client and decodes the JSON response into out.
func (g *PaytmGateway) paytmCall(ctx context.Context, reqURL string, body []byte, headers map[string]string, out any) error {
	var rdr io.Reader
	if body != nil {
		rdr = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, reqURL, rdr)
	if err != nil {
		return err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := sharedHTTPClient.Do(req)
	if err != nil {
		return fmt.Errorf("paytm: http: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode >= 400 {
		return fmt.Errorf("paytm: API returned %s: %s", resp.Status, truncate(string(respBody), 300))
	}
	if out != nil && len(respBody) > 0 {
		if err := json.Unmarshal(respBody, out); err != nil {
			return fmt.Errorf("paytm: decode response: %w", err)
		}
	}
	return nil
}

// CreateCheckout initiates a Paytm transaction and returns the hosted checkout URL:
//
//	POST {host}/theia/api/v1/initiateTransaction?mid={mid}&orderId={orderId}
//	     body {head: {requestType: "Payment", mid, orderId, channelId: "WEB",
//	     txnAmount: {value, currency}, website, callbackUrl, userInfo}, body: {}}
//	     with the whole-body checksum embedded in head (plus the x-mid header)
//	     → txnToken, then return
//	{host}/theia/api/v1/transaction?mid={mid}&orderId={orderId}&txnToken={txnToken}
func (g *PaytmGateway) CreateCheckout(ctx context.Context, order paygate.Order) (string, error) {
	if g.merchantID == "" || g.merchantKey == "" {
		return "", fmt.Errorf("paytm: merchant_id and merchant_key required")
	}
	if order.Amount.LessThanOrEqual(decimal.Zero) {
		return "", fmt.Errorf("paytm: amount must be positive")
	}
	currency := order.Currency
	if currency == "" {
		currency = "INR"
	}
	custID := order.CustomerEmail
	if custID == "" {
		custID = order.OrderID
	}

	head := map[string]any{
		"requestType": "Payment",
		"mid":         g.merchantID,
		"orderId":     order.OrderID,
		"channelId":   "WEB",
		"txnAmount":   map[string]string{"value": order.Amount.StringFixed(2), "currency": currency},
		"website":     g.website,
		"userInfo":    map[string]string{"custId": custID},
	}
	if order.WebhookURL != "" {
		head["callbackUrl"] = order.WebhookURL
	}
	doc := map[string]any{"head": head, "body": map[string]any{}}
	docJSON, err := json.Marshal(doc)
	if err != nil {
		return "", fmt.Errorf("paytm: encode request: %w", err)
	}
	// Checksum = HMAC over the whole compact JSON body, embedded in head.
	head["checksum"] = paytmHMAC(string(docJSON), g.merchantKey)
	if docJSON, err = json.Marshal(doc); err != nil {
		return "", fmt.Errorf("paytm: encode request: %w", err)
	}

	initiateURL := g.hostFor() + "/theia/api/v1/initiateTransaction?mid=" +
		url.QueryEscape(g.merchantID) + "&orderId=" + url.QueryEscape(order.OrderID)
	var out struct {
		TxnToken   string           `json:"txnToken"`
		ResultInfo *paytmResultInfo `json:"resultInfo"`
		Body       struct {
			TxnToken   string           `json:"txnToken"`
			ResultInfo *paytmResultInfo `json:"resultInfo"`
		} `json:"body"`
	}
	if err := g.paytmCall(ctx, initiateURL, docJSON, map[string]string{"x-mid": g.merchantID}, &out); err != nil {
		return "", err
	}
	ri := out.ResultInfo
	if ri == nil {
		ri = out.Body.ResultInfo
	}
	if ri != nil && ri.ResultStatus == "F" {
		return "", fmt.Errorf("paytm: initiateTransaction failed: %s", truncate(ri.ResultMsg, 200))
	}
	txnToken := out.TxnToken
	if txnToken == "" {
		txnToken = out.Body.TxnToken
	}
	if txnToken == "" {
		return "", fmt.Errorf("paytm: txnToken missing in initiateTransaction response")
	}
	return g.hostFor() + "/theia/api/v1/transaction?mid=" + url.QueryEscape(g.merchantID) +
		"&orderId=" + url.QueryEscape(order.OrderID) + "&txnToken=" + url.QueryEscape(txnToken), nil
}

// HandleWebhook verifies the CHECKSUMHASH on Paytm's form-encoded callback
// (ORDERID, TXNID, STATUS, ...) and maps STATUS to the unified payment status.
func (g *PaytmGateway) HandleWebhook(ctx context.Context, payload []byte, headers http.Header) (paygate.OrderResult, error) {
	if g.merchantKey == "" {
		return paygate.OrderResult{}, fmt.Errorf("paytm: merchant_key required")
	}
	vals, err := url.ParseQuery(string(payload))
	if err != nil {
		return paygate.OrderResult{}, fmt.Errorf("paytm: invalid callback payload: %w", err)
	}
	params := make(map[string]string, len(vals))
	for k, v := range vals {
		if len(v) > 0 {
			params[k] = v[0]
		}
	}
	received := strings.TrimSpace(params["CHECKSUMHASH"])
	delete(params, "CHECKSUMHASH")
	if received == "" {
		return paygate.OrderResult{}, fmt.Errorf("paytm: missing CHECKSUMHASH in callback")
	}
	expected := paytmChecksum(params, g.merchantKey)
	if !hmac.Equal([]byte(expected), []byte(received)) {
		return paygate.OrderResult{}, fmt.Errorf("paytm: callback checksum mismatch")
	}

	status := paygate.StatusPending
	switch params["STATUS"] {
	case "TXN_SUCCESS":
		status = paygate.StatusSucceeded
	case "TXN_FAILURE":
		status = paygate.StatusFailed
	}
	return paygate.OrderResult{
		OrderID:       params["ORDERID"],
		PaymentStatus: status,
		TransactionID: params["TXNID"],
		RawResponse:   payload,
	}, nil
}

// Refund issues a (full or partial) refund:
//
//	POST {host}/refund/api/v1/refund
//	     {mid, orderId, refId: orderId+"-refund", txnType: "REFUND",
//	      refundAmount: "10.00"} with the HMAC checksum of the exact body
//	     bytes in the Content-checksum header.
func (g *PaytmGateway) Refund(ctx context.Context, order paygate.Order, amount decimal.Decimal) error {
	if g.merchantID == "" || g.merchantKey == "" {
		return fmt.Errorf("paytm: merchant_id and merchant_key required")
	}
	amt := amount
	if !amt.GreaterThan(decimal.Zero) {
		amt = order.Amount // zero amount → full refund
	}
	if !amt.GreaterThan(decimal.Zero) {
		return fmt.Errorf("paytm: amount must be positive")
	}
	body := map[string]string{
		"mid":          g.merchantID,
		"orderId":      order.OrderID,
		"refId":        order.OrderID + "-refund",
		"txnType":      "REFUND",
		"refundAmount": amt.StringFixed(2),
	}
	bodyJSON, err := json.Marshal(body)
	if err != nil {
		return fmt.Errorf("paytm: encode refund request: %w", err)
	}

	var out struct {
		ResultInfo *paytmResultInfo `json:"resultInfo"`
		Body       struct {
			ResultInfo *paytmResultInfo `json:"resultInfo"`
		} `json:"body"`
	}
	headers := map[string]string{"Content-checksum": paytmHMAC(string(bodyJSON), g.merchantKey)}
	if err := g.paytmCall(ctx, g.hostFor()+"/refund/api/v1/refund", bodyJSON, headers, &out); err != nil {
		return err
	}
	ri := out.ResultInfo
	if ri == nil {
		ri = out.Body.ResultInfo
	}
	if ri != nil && ri.ResultStatus == "F" {
		return fmt.Errorf("paytm: refund failed: %s", truncate(ri.ResultMsg, 200))
	}
	return nil
}

func init() {
	paygate.DefaultRegistry().Register(NewPaytm(nil))
	paygate.RegisterFactory("paytm", NewPaytm)
}
