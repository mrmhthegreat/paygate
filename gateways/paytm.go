package gateways

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"

	"github.com/shopspring/decimal"

	"github.com/mrmhthegreat/paygate"
)

// ============================================================
// Paytm (India)
//
//	initiateTransaction: POST /theia/api/v1/initiateTransaction → txnToken
//	payment page:        POST /theia/api/v1/showPaymentPage (browser)
//	callback:            form POST signed with CHECKSUMHASH
//	refund:              POST /refund/apply
// ============================================================

// PaytmGateway implements paygate.PaymentGateway for Paytm.
type PaytmGateway struct {
	merchantID  string
	merchantKey string // signs requests and callbacks
	mode        string // "live", anything else is staging
	website     string
}

// NewPaytm constructs a PaytmGateway from the merchant's stored settings.
//
// Settings keys:
//
//	merchant_id    — Paytm merchant ID (MID)
//	merchant_key   — Paytm merchant key (16, 24 or 32 characters)
//	mode           — "live" or "sandbox" (default)
//	website        — Paytm website name (default DEFAULT live, WEBSTAGING staging)
func NewPaytm(settings map[string]string) paygate.PaymentGateway {
	g := &PaytmGateway{
		merchantID:  settings["merchant_id"],
		merchantKey: settings["merchant_key"],
		mode:        firstNonEmpty(settings["mode"], "sandbox"),
		website:     settings["website"],
	}
	if g.website == "" {
		g.website = "WEBSTAGING"
		if g.mode == "live" {
			g.website = "DEFAULT"
		}
	}
	return g
}

func (g *PaytmGateway) Name() string { return "paytm" }

// Overridable for tests.
var (
	paytmLiveAPIBase  = "https://secure.paytmpayments.com"
	paytmStageAPIBase = "https://securestage.paytmpayments.com"
)

func (g *PaytmGateway) hostFor() string {
	if g.mode == "live" {
		return paytmLiveAPIBase
	}
	return paytmStageAPIBase
}

// Paytm's checksum is AES-CBC(sha256hex(data + "|" + salt) + salt) under the
// merchant key with a fixed IV and a random four character salt.
const paytmIV = "@@@@&&&&####$$$$"

func paytmHash(data, salt string) string {
	sum := sha256.Sum256([]byte(data + "|" + salt))
	return hex.EncodeToString(sum[:]) + salt
}

// paytmSign returns the checksum of data.
func paytmSign(data, key string) (string, error) {
	block, err := aes.NewCipher([]byte(key))
	if err != nil {
		return "", fmt.Errorf("paytm: merchant_key: %w", err)
	}
	plain := []byte(paytmHash(data, randomHex(2)))
	pad := aes.BlockSize - len(plain)%aes.BlockSize
	plain = append(plain, bytes.Repeat([]byte{byte(pad)}, pad)...)
	cipher.NewCBCEncrypter(block, []byte(paytmIV)).CryptBlocks(plain, plain)
	return base64.StdEncoding.EncodeToString(plain), nil
}

// paytmVerify checks a checksum received from Paytm.
func paytmVerify(data, key, checksum string) bool {
	block, err := aes.NewCipher([]byte(key))
	if err != nil {
		return false
	}
	raw, err := base64.StdEncoding.DecodeString(checksum)
	if err != nil || len(raw) == 0 || len(raw)%aes.BlockSize != 0 {
		return false
	}
	cipher.NewCBCDecrypter(block, []byte(paytmIV)).CryptBlocks(raw, raw)
	pad := int(raw[len(raw)-1])
	const hashLen, saltLen = 2 * sha256.Size, 4
	if len(raw)-pad != hashLen+saltLen {
		return false
	}
	plain := string(raw[:len(raw)-pad])
	return hmac.Equal([]byte(plain), []byte(paytmHash(data, plain[hashLen:])))
}

// paytmJoinParams joins callback values by sorted key, as Paytm signs them.
func paytmJoinParams(params map[string]string) string {
	keys := make([]string, 0, len(params))
	for k := range params {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	values := make([]string, 0, len(keys))
	for _, k := range keys {
		v := params[k]
		if strings.EqualFold(v, "null") {
			v = ""
		}
		values = append(values, v)
	}
	return strings.Join(values, "|")
}

// paytmResultInfo is Paytm's standard result block.
type paytmResultInfo struct {
	ResultStatus string `json:"resultStatus"`
	ResultMsg    string `json:"resultMsg"`
}

// paytmCall signs body, wraps it in Paytm's {head, body} envelope and decodes
// the body of the reply into out.
func (g *PaytmGateway) paytmCall(ctx context.Context, path string, body, out any) error {
	bodyJSON, err := json.Marshal(body)
	if err != nil {
		return fmt.Errorf("paytm: encode request: %w", err)
	}
	signature, err := paytmSign(string(bodyJSON), g.merchantKey)
	if err != nil {
		return err
	}
	// The signature covers these exact bytes. RawMessage keeps them, as they
	// are already compact and escaped.
	doc, err := json.Marshal(map[string]any{
		"head": map[string]string{"signature": signature},
		"body": json.RawMessage(bodyJSON),
	})
	if err != nil {
		return fmt.Errorf("paytm: encode request: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, g.hostFor()+path, bytes.NewReader(doc))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := doHTTP(req)
	if err != nil {
		return fmt.Errorf("paytm: http: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode >= 400 {
		return fmt.Errorf("paytm: API returned %s: %s", resp.Status, truncate(string(respBody), 300))
	}
	envelope := struct {
		Body any `json:"body"`
	}{Body: out}
	if err := json.Unmarshal(respBody, &envelope); err != nil {
		return fmt.Errorf("paytm: decode response: %w", err)
	}
	return nil
}

// CreateCheckout starts a transaction and returns Paytm's payment page. The
// page takes the token as a browser POST, so the result is a self-submitting
// form; send it with paygate.Redirect.
func (g *PaytmGateway) CreateCheckout(ctx context.Context, order paygate.Order) (string, error) {
	if g.merchantID == "" || g.merchantKey == "" {
		return "", fmt.Errorf("paytm: merchant_id and merchant_key required")
	}
	if order.Amount.LessThanOrEqual(decimal.Zero) {
		return "", fmt.Errorf("paytm: amount must be positive")
	}
	query := "?mid=" + url.QueryEscape(g.merchantID) + "&orderId=" + url.QueryEscape(order.OrderID)
	body := map[string]any{
		"requestType": "Payment",
		"mid":         g.merchantID,
		"websiteName": g.website,
		"orderId":     order.OrderID,
		"callbackUrl": firstNonEmpty(order.WebhookURL, order.RedirectURL),
		"txnAmount": map[string]string{
			"value":    order.Amount.StringFixed(2),
			"currency": firstNonEmpty(order.Currency, "INR"),
		},
		"userInfo": map[string]string{"custId": firstNonEmpty(order.CustomerEmail, order.OrderID)},
	}
	var out struct {
		TxnToken   string          `json:"txnToken"`
		ResultInfo paytmResultInfo `json:"resultInfo"`
	}
	if err := g.paytmCall(ctx, "/theia/api/v1/initiateTransaction"+query, body, &out); err != nil {
		return "", err
	}
	if out.TxnToken == "" {
		return "", fmt.Errorf("paytm: initiateTransaction failed: %s",
			truncate(firstNonEmpty(out.ResultInfo.ResultMsg, "no txnToken returned"), 200))
	}
	return postForm(g.hostFor()+"/theia/api/v1/showPaymentPage"+query, []formField{
		{"mid", g.merchantID},
		{"orderId", order.OrderID},
		{"txnToken", out.TxnToken},
	}), nil
}

// HandleWebhook verifies the CHECKSUMHASH of the form that Paytm posts
// through the customer's browser and maps STATUS.
func (g *PaytmGateway) HandleWebhook(ctx context.Context, payload []byte, headers http.Header) (paygate.OrderResult, error) {
	if g.merchantKey == "" {
		return paygate.OrderResult{}, fmt.Errorf("paytm: merchant_key required")
	}
	vals, err := url.ParseQuery(string(payload))
	if err != nil {
		return paygate.OrderResult{}, fmt.Errorf("paytm: invalid callback payload: %w", err)
	}
	params := make(map[string]string, len(vals))
	for k := range vals {
		params[k] = vals.Get(k)
	}
	checksum := params["CHECKSUMHASH"]
	delete(params, "CHECKSUMHASH")
	if !paytmVerify(paytmJoinParams(params), g.merchantKey, checksum) {
		return paygate.OrderResult{}, fmt.Errorf("paytm: callback checksum missing or wrong")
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

// Refund issues a full or partial refund: POST /refund/apply. A zero amount
// refunds order.Amount. Paytm settles refunds later, so nil means accepted.
func (g *PaytmGateway) Refund(ctx context.Context, order paygate.Order, amount decimal.Decimal) error {
	if g.merchantID == "" || g.merchantKey == "" {
		return fmt.Errorf("paytm: merchant_id and merchant_key required")
	}
	if order.TransactionID == "" {
		return fmt.Errorf("paytm: no transaction id known for order %s", order.OrderID)
	}
	if !amount.GreaterThan(decimal.Zero) {
		amount = order.Amount // full refund
	}
	if !amount.GreaterThan(decimal.Zero) {
		return fmt.Errorf("paytm: refund amount must be positive")
	}
	var out struct {
		ResultInfo paytmResultInfo `json:"resultInfo"`
	}
	if err := g.paytmCall(ctx, "/refund/apply", map[string]string{
		"mid":          g.merchantID,
		"txnType":      "REFUND",
		"orderId":      order.OrderID,
		"txnId":        order.TransactionID,
		"refId":        "R" + randomHex(12),
		"refundAmount": amount.StringFixed(2),
	}, &out); err != nil {
		return err
	}
	switch out.ResultInfo.ResultStatus {
	case "TXN_SUCCESS", "PENDING":
		return nil
	}
	return fmt.Errorf("paytm: refund failed: %s", truncate(out.ResultInfo.ResultMsg, 200))
}

func init() {
	paygate.DefaultRegistry().Register(NewPaytm(nil))
	paygate.RegisterFactory("paytm", NewPaytm)
}
