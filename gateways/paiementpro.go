package gateways

import (
	"bytes"
	"context"
	"crypto/hmac"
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
// PaiementPro (Côte d'Ivoire / West Africa)
// HTTP client only — no vendor SDK.
// ============================================================

// PaiementproGateway implements paygate.PaymentGateway for PaiementPro.
type PaiementproGateway struct {
	merchantID     string
	callbackSecret string // signs the notification URL
}

// NewPaiementpro constructs a PaiementproGateway from the merchant's stored settings.
//
// Settings keys:
//
//	merchant_id      — PaiementPro merchant ID
//	callback_secret  — any long random string; signs the notification URL
//	api_key          — used in place of callback_secret when that is empty
func NewPaiementpro(settings map[string]string) paygate.PaymentGateway {
	g := &PaiementproGateway{}
	if settings != nil {
		g.merchantID = settings["merchant_id"]
		g.callbackSecret = firstNonEmpty(settings["callback_secret"], settings["api_key"])
	}
	return g
}

func (g *PaiementproGateway) Name() string { return "paiementpro" }

// paiementproAPIBase is overridable for tests.
var paiementproAPIBase = "https://www.paiementpro.net"

// paiementproCall POSTs a JSON document to a PaiementPro webservice endpoint
// and decodes the JSON reply into out.
func (g *PaiementproGateway) paiementproCall(ctx context.Context, path string, payload any, out any) error {
	body, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, paiementproAPIBase+path, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json; charset=utf-8")
	resp, err := doHTTP(req)
	if err != nil {
		return fmt.Errorf("paiementpro: http: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode >= 400 {
		return fmt.Errorf("paiementpro: API returned %s: %s", resp.Status, truncate(string(respBody), 300))
	}
	if out != nil && len(respBody) > 0 {
		if err := json.Unmarshal(respBody, out); err != nil {
			return fmt.Errorf("paiementpro: decode response: %w", err)
		}
	}
	return nil
}

// CreateCheckout initializes a PaiementPro transaction and returns the hosted
// payment URL.
//
// description, channel, countryCurrencyCode, referenceNumber, customerEmail,
// customerFirstName, customerLastname, customerPhoneNumber, notificationURL,
// returnURL, returnContext}; a successful reply carries {success: true, url}.
func (g *PaiementproGateway) CreateCheckout(ctx context.Context, order paygate.Order) (string, error) {
	if g.merchantID == "" {
		return "", fmt.Errorf("paiementpro: merchant_id required")
	}
	if order.Amount.LessThanOrEqual(decimal.Zero) {
		return "", fmt.Errorf("paiementpro: amount must be positive")
	}

	if g.callbackSecret == "" {
		return "", fmt.Errorf("paiementpro: callback_secret required")
	}
	if order.WebhookURL == "" {
		return "", fmt.Errorf("paiementpro: webhook_url required")
	}

	referenceNumber := "REF-" + randomHex(8)
	description := order.Description
	if description == "" {
		description = "Payment"
	}
	// The callback carries no signature, so the notification URL holds a token
	// that only PaiementPro's server gets to see. It must not go into the
	// return URL, which the customer can read.
	notifyURL := addQuery(order.WebhookURL, "order_id", order.OrderID)
	notifyURL = addQuery(notifyURL, "paygate_token", callbackToken(g.callbackSecret, "paiementpro", order.OrderID))
	first, last := splitName(order.CustomerName)

	payload := map[string]any{
		"merchantId":          g.merchantID,
		"amount":              jsonAmount(order.Amount),
		"description":         description,
		"channel":             "CARD",
		"countryCurrencyCode": order.Currency,
		"referenceNumber":     referenceNumber,
		"customerEmail":       order.CustomerEmail,
		"customerFirstName":   first,
		"customerLastname":    firstNonEmpty(last, first), // API field name uses a lowercase n
		"customerPhoneNumber": order.CustomerPhone,
		"notificationURL":     notifyURL,
		"returnURL":           firstNonEmpty(order.RedirectURL, order.WebhookURL),
		"returnContext":       order.OrderID,
	}

	var out struct {
		Success bool   `json:"success"`
		URL     string `json:"url"`
		Message string `json:"message"`
	}
	if err := g.paiementproCall(ctx, "/webservice/onlinepayment/init/curl-init.php", payload, &out); err != nil {
		return "", err
	}
	if !out.Success || out.URL == "" {
		msg := out.Message
		if msg == "" {
			msg = "initialization failed"
		}
		return "", fmt.Errorf("paiementpro: %s", msg)
	}
	return out.URL, nil
}

// HandleWebhook parses the PaiementPro notification. The order id and its
// token come from the query string of the notification URL, so the request must
// be read with paygate.ReadWebhook (paygate.Handler does so).
func (g *PaiementproGateway) HandleWebhook(ctx context.Context, payload []byte, headers http.Header) (paygate.OrderResult, error) {
	if g.callbackSecret == "" {
		return paygate.OrderResult{}, fmt.Errorf("paiementpro: callback_secret required")
	}
	query := callbackQuery(headers)
	orderID := query.Get("order_id")
	if orderID == "" || !hmac.Equal([]byte(query.Get("paygate_token")),
		[]byte(callbackToken(g.callbackSecret, "paiementpro", orderID))) {
		return paygate.OrderResult{}, fmt.Errorf("paiementpro: callback token missing or wrong")
	}
	params := g.paiementproParams(payload)

	// (loose numeric comparison, so "0"/"00" both succeed).
	status := paygate.StatusFailed
	if code, ok := params["responsecode"]; ok {
		if n, err := strconv.Atoi(strings.TrimSpace(code)); err == nil && n == 0 {
			status = paygate.StatusSucceeded
		}
	}

	transactionID := params["token"]
	if transactionID == "" {
		transactionID = params["referenceNumber"] // payment_link_id ("REF-...")
	}

	return paygate.OrderResult{
		OrderID:       orderID,
		PaymentStatus: status,
		TransactionID: transactionID,
		RawResponse:   payload,
	}, nil
}

// Refund is not available: PaiementPro has no public refund API.
func (g *PaiementproGateway) Refund(ctx context.Context, order paygate.Order, amount decimal.Decimal) error {
	return refundUnsupported("paiementpro")
}

// paiementproParams parses the callback payload as a form-encoded body
// (PaiementPro posts url-encoded parameters) and falls back to a flat JSON
// object.
func (g *PaiementproGateway) paiementproParams(payload []byte) map[string]string {
	params := map[string]string{}
	if vals, err := url.ParseQuery(string(payload)); err == nil {
		for k, vs := range vals {
			if len(vs) > 0 {
				params[k] = vs[0]
			}
		}
	}
	if len(params) == 0 {
		var obj map[string]any
		if err := json.Unmarshal(payload, &obj); err == nil {
			for k, v := range obj {
				switch t := v.(type) {
				case string:
					params[k] = t
				case float64:
					params[k] = strconv.FormatFloat(t, 'f', -1, 64)
				case bool:
					if t {
						params[k] = "1"
					}
				}
			}
		}
	}
	return params
}

func init() {
	paygate.DefaultRegistry().Register(NewPaiementpro(nil))
	paygate.RegisterFactory("paiementpro", NewPaiementpro)
}
