package gateways

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha512"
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
// Ozow (South Africa)
// HTTP client only. Ozow is a two-step flow: sign a JSON payment request
// with a SHA-512 hash of the concatenated fields, POST it to
// api.ozow.com/postpaymentrequest and redirect the buyer to the returned
// ============================================================

// OzowGateway implements paygate.PaymentGateway for Ozow.
type OzowGateway struct {
	siteCode   string // Ozow site code
	privateKey string // Ozow private key (used for the hash)
	apiKey     string // Ozow API key (sent as the ApiKey header)
	mode       string // "sandbox" or "live"
}

// NewOzow constructs an OzowGateway from the merchant's stored settings.
//
// Settings keys:
//
//	site_code    — Ozow site code
//	private_key  — Ozow private key (signs the payment request hash)
//	api_key      — Ozow API key
func NewOzow(settings map[string]string) paygate.PaymentGateway {
	g := &OzowGateway{mode: "sandbox"}
	if settings != nil {
		g.siteCode = settings["site_code"]
		g.privateKey = settings["private_key"]
		g.apiKey = settings["api_key"]
		if m := settings["mode"]; m != "" {
			g.mode = m
		}
	}
	return g
}

func (g *OzowGateway) Name() string { return "ozow" }

// ozowAPIBase serves both modes (isTest decides). Overridable for tests.
var ozowAPIBase = "https://api.ozow.com"

// CreateCheckout builds the signed payment request, POSTs it to Ozow and
// Ozow's documented payment-init flow.
//
// The hash input order (siteCode + country + currency + amount + ...):
//
//	inputString = siteCode + countryCode + currencyCode + amount +
//	              transactionReference + bankReference + cancelUrl +
//	              errorUrl + successUrl + notifyUrl + isTest + privateKey
//	hashCheck   = sha512( strtolower(inputString) )   (hex)
func (g *OzowGateway) CreateCheckout(ctx context.Context, order paygate.Order) (string, error) {
	if g.siteCode == "" || g.privateKey == "" || g.apiKey == "" {
		return "", fmt.Errorf("ozow: site_code, private_key, and api_key required")
	}
	if order.Amount.LessThanOrEqual(decimal.Zero) {
		return "", fmt.Errorf("ozow: amount must be positive")
	}
	if order.RedirectURL == "" {
		return "", fmt.Errorf("ozow: redirect_url required")
	}
	notifyURL := firstNonEmpty(order.WebhookURL, order.RedirectURL)

	countryCode := "ZA" // country code is fixed to ZA
	currencyCode := order.Currency
	if currencyCode == "" {
		currencyCode = "ZAR" // Ozow is ZAR-only
	}
	formattedAmount := order.Amount.StringFixed(2)
	transactionReference := order.OrderID
	bankReference := transactionReference
	if len(bankReference) > 20 {
		bankReference = bankReference[:20]
	}
	isTest := g.mode == "sandbox"
	isTestStr := "false"
	if isTest {
		isTestStr = "true"
	}

	// this adapter has a single redirect URL used for all of them.
	cancelURL := order.RedirectURL
	errorURL := order.RedirectURL
	successURL := order.RedirectURL

	inputString := g.siteCode + countryCode + currencyCode + formattedAmount +
		transactionReference + bankReference + cancelURL + errorURL +
		successURL + notifyURL + isTestStr + g.privateKey
	sum := sha512.Sum512([]byte(strings.ToLower(inputString)))
	hashCheck := hex.EncodeToString(sum[:])

	body := map[string]any{
		"siteCode":             g.siteCode,
		"countryCode":          countryCode,
		"currencyCode":         currencyCode,
		"amount":               formattedAmount,
		"transactionReference": transactionReference,
		"bankReference":        bankReference,
		"cancelUrl":            cancelURL,
		"errorUrl":             errorURL,
		"successUrl":           successURL,
		"notifyUrl":            notifyURL,
		"isTest":               isTest,
		"hashCheck":            hashCheck,
	}

	buf, err := json.Marshal(body)
	if err != nil {
		return "", fmt.Errorf("ozow: encode request: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost,
		ozowAPIBase+"/postpaymentrequest", bytes.NewReader(buf))
	if err != nil {
		return "", err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("ApiKey", g.apiKey)
	req.Header.Set("Content-Type", "application/json")
	resp, err := doHTTP(req)
	if err != nil {
		return "", fmt.Errorf("ozow: http: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))

	var out struct {
		URL           string `json:"url"`
		TransactionID string `json:"transactionId"`
		ErrorMessage  string `json:"errorMessage"`
		Message       string `json:"message"`
	}
	if err := json.Unmarshal(respBody, &out); err != nil {
		return "", fmt.Errorf("ozow: decode response: %w", err)
	}
	if out.URL != "" {
		return out.URL, nil
	}
	if out.ErrorMessage != "" {
		return "", fmt.Errorf("ozow: %s", out.ErrorMessage)
	}
	if out.Message != "" {
		return "", fmt.Errorf("ozow: %s", out.Message)
	}
	return "", fmt.Errorf("ozow: payment URL missing in response (HTTP %s)", resp.Status)
}

// ozowResponseHash signs the notification fields in Ozow's documented order.
func ozowResponseHash(vals url.Values, privateKey string) string {
	var b strings.Builder
	for _, k := range []string{
		"SiteCode", "TransactionId", "TransactionReference", "Amount", "Status",
		"Optional1", "Optional2", "Optional3", "Optional4", "Optional5",
		"CurrencyCode", "IsTest", "StatusMessage",
	} {
		b.WriteString(vals.Get(k))
	}
	b.WriteString(privateKey)
	sum := sha512.Sum512([]byte(strings.ToLower(b.String())))
	return hex.EncodeToString(sum[:])
}

// HandleWebhook verifies the Hash field of Ozow's notification and maps its
// Status.
func (g *OzowGateway) HandleWebhook(ctx context.Context, payload []byte, headers http.Header) (paygate.OrderResult, error) {
	if g.privateKey == "" {
		return paygate.OrderResult{}, fmt.Errorf("ozow: private_key not configured")
	}
	vals, err := url.ParseQuery(string(payload))
	if err != nil {
		return paygate.OrderResult{}, fmt.Errorf("ozow: invalid callback payload: %w", err)
	}
	// Ozow drops leading zeros from the hash.
	got := strings.TrimLeft(strings.ToLower(vals.Get("Hash")), "0")
	want := strings.TrimLeft(ozowResponseHash(vals, g.privateKey), "0")
	if !hmac.Equal([]byte(got), []byte(want)) {
		return paygate.OrderResult{}, fmt.Errorf("ozow: response hash missing or wrong")
	}

	status := paygate.StatusPending // Pending, PendingInvestigation
	switch vals.Get("Status") {
	case "Complete":
		status = paygate.StatusSucceeded
	case "Cancelled", "Error", "Abandoned":
		status = paygate.StatusFailed
	}
	return paygate.OrderResult{
		OrderID:       vals.Get("TransactionReference"),
		PaymentStatus: status,
		TransactionID: vals.Get("TransactionId"),
		RawResponse:   payload,
	}, nil
}

// Refund is not implemented: refunds are made from the Ozow dashboard.
func (g *OzowGateway) Refund(ctx context.Context, order paygate.Order, amount decimal.Decimal) error {
	return refundUnsupported("ozow")
}

func init() {
	paygate.DefaultRegistry().Register(NewOzow(nil))
	paygate.RegisterFactory("ozow", NewOzow)
}
