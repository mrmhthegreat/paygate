package gateways

import (
	"bytes"
	"context"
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
// PaiementPro (Côte d'Ivoire / West Africa)
// HTTP client only — no vendor SDK.
// ============================================================

// PaiementproGateway implements paygate.PaymentGateway for PaiementPro.
type PaiementproGateway struct {
	merchantID string
	apiKey     string
	mode       string
	//             integration always calls the live PaiementPro host)
}

// New constructs a PaiementproGateway from the merchant's stored settings.
//
// Settings keys:
//
//	mode        — "sandbox" or "live"
//	enabled     — "1" / "0"
func NewPaiementpro(settings map[string]string) paygate.PaymentGateway {
	g := &PaiementproGateway{mode: "sandbox"}
	if settings != nil {
		g.merchantID = settings["merchant_id"]
		g.apiKey = settings["api_key"]
		if m := settings["mode"]; m != "" {
			g.mode = m
		}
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
	resp, err := sharedHTTPClient.Do(req)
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

	referenceNumber := "REF-" + strconv.FormatInt(time.Now().Unix(), 10)
	description := order.Description
	if description == "" {
		description = "Payment"
	}
	// rides in that URL's query string. Here the URLs come from the order.
	notifyURL := order.WebhookURL
	if notifyURL == "" {
		notifyURL = order.RedirectURL
	}
	returnURL := order.RedirectURL
	if returnURL == "" {
		returnURL = notifyURL
	}
	amount, _ := order.Amount.Float64()

	payload := map[string]any{
		"merchantId":          g.merchantID,
		"amount":              amount,
		"description":         description,
		"channel":             "CARD",
		"countryCurrencyCode": order.Currency,
		"referenceNumber":     referenceNumber,
		"customerEmail":       order.CustomerEmail,
		"customerFirstName":   order.CustomerName,
		"customerLastname":    order.CustomerName, // API field name uses a lowercase n
		"customerPhoneNumber": "",
		"notificationURL":     notifyURL,
		"returnURL":           returnURL,
		// carry the order id so the callback can be mapped back to the order.
		"returnContext": order.OrderID,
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

// HandleWebhook parses the PaiementPro callback (form POST).
//
// success is decided solely
// by the callback's responsecode == 0 (no server-to-server status call). The
// is echoed via returnContext / order_id).
func (g *PaiementproGateway) HandleWebhook(ctx context.Context, payload []byte, headers http.Header) (paygate.OrderResult, error) {
	if g.merchantID == "" {
		return paygate.OrderResult{}, fmt.Errorf("paiementpro: merchant_id required")
	}
	params := g.paiementproParams(payload)
	if len(params) == 0 {
		return paygate.OrderResult{}, fmt.Errorf("paiementpro: empty callback payload")
	}

	orderID := ""
	for _, key := range []string{"order_id", "custom_data", "returnContext"} {
		if v := params[key]; v != "" {
			orderID = v
			break
		}
	}
	if orderID == "" {
		return paygate.OrderResult{}, fmt.Errorf("paiementpro: order_id missing in callback")
	}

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

// no public refund REST API; refunds are handled from the merchant portal.
func (g *PaiementproGateway) Refund(ctx context.Context, order paygate.Order, amount decimal.Decimal) error {
	return fmt.Errorf("paiementpro: refunds not supported")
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
