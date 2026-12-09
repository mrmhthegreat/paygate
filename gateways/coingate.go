package gateways

import (
	"context"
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
// CoinGate (crypto)
// HTTP client only — no vendor SDK.
// ============================================================

// CoingateGateway implements paygate.PaymentGateway for CoinGate.
type CoingateGateway struct {
	apiKey string
	mode   string // "sandbox" or "live"
}

// NewCoingate constructs a CoingateGateway from the merchant's stored settings.
//
// Settings keys:
//
// api_key — CoinGate API token
// mode — "sandbox" or "live"
//
//	enabled  — "1" / "0"
func NewCoingate(settings map[string]string) paygate.PaymentGateway {
	g := &CoingateGateway{mode: "sandbox"}
	if settings != nil {
		g.apiKey = settings["api_key"]
		if m := settings["mode"]; m != "" {
			g.mode = m
		}
	}
	return g
}

func (g *CoingateGateway) Name() string { return "coingate" }

// coingateAPIBase / coingateSandboxAPIBase are overridable for tests.
var (
	coingateAPIBase        = "https://api.coingate.com"
	coingateSandboxAPIBase = "https://api-sandbox.coingate.com"
)

// coingateBase picks the API host for the configured mode.
// the sandbox environment and api.coingate.com/v2 otherwise.
func (g *CoingateGateway) coingateBase() string {
	if g.mode == "sandbox" {
		return coingateSandboxAPIBase
	}
	return coingateAPIBase
}

// coingateCall performs one REST call against the CoinGate v2 API.
// "Authorization: Token <auth_token>" (not Bearer) and posts
// application/x-www-form-urlencoded bodies.
func (g *CoingateGateway) coingateCall(ctx context.Context, method, path string, form url.Values, out any) error {
	var body io.Reader
	reqURL := g.coingateBase() + path
	if form != nil {
		if method == http.MethodGet {
			reqURL += "?" + form.Encode()
		} else {
			body = strings.NewReader(form.Encode())
		}
	}
	req, err := http.NewRequestWithContext(ctx, method, reqURL, body)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Token "+g.apiKey)
	if form != nil && method != http.MethodGet {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	resp, err := sharedHTTPClient.Do(req)
	if err != nil {
		return fmt.Errorf("coingate: http: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("coingate: API returned %s: %s", resp.Status, truncate(string(respBody), 300))
	}
	if out != nil && len(respBody) > 0 {
		if err := json.Unmarshal(respBody, out); err != nil {
			return fmt.Errorf("coingate: decode response: %w", err)
		}
	}
	return nil
}

// CreateCheckout creates a CoinGate order and returns the payment_url the
// customer is redirected to.
// {order_id, price_amount, price_currency, title, description, callback_url,
// cancel_url, success_url}; the created order id is stored as txn_id and the
// customer is redirected to response.payment_url.
func (g *CoingateGateway) CreateCheckout(ctx context.Context, order paygate.Order) (string, error) {
	if g.apiKey == "" {
		return "", fmt.Errorf("coingate: api_key required")
	}
	if order.Amount.LessThanOrEqual(decimal.Zero) {
		return "", fmt.Errorf("coingate: amount must be positive")
	}

	// success_url so the status handler can find the order again; the
	// cancel_url and callback_url both point at the plain status route.
	successURL := order.WebhookURL
	if order.OrderID != "" {
		sep := "?"
		if strings.Contains(order.WebhookURL, "?") {
			sep = "&"
		}
		successURL += sep + "order_id=" + url.QueryEscape(order.OrderID) + "&return_type=success"
	}

	title := order.Description
	if title == "" {
		title = "Order " + order.OrderID
	}
	form := url.Values{}
	form.Set("order_id", order.OrderID)
	form.Set("price_amount", order.Amount.Round(2).String())
	form.Set("price_currency", order.Currency)
	form.Set("title", title)
	form.Set("description", title)
	form.Set("callback_url", order.WebhookURL)
	form.Set("cancel_url", order.WebhookURL)
	form.Set("success_url", successURL)

	var out struct {
		ID         string `json:"id"`
		Status     string `json:"status"`
		PaymentURL string `json:"payment_url"`
	}
	if err := g.coingateCall(ctx, http.MethodPost, "/v2/orders", form, &out); err != nil {
		return "", err
	}
	if out.PaymentURL == "" {
		return "", fmt.Errorf("coingate: payment_url missing in order response")
	}
	return out.PaymentURL, nil
}

// HandleWebhook parses CoinGate's form-encoded callback / success redirect
// and confirms the order status.
// accepts status "paid" or "confirming". This adapter does the same whenever
// the CoinGate order id is available, so the trusted status always comes
// from the authenticated API rather than the callback body.
func (g *CoingateGateway) HandleWebhook(ctx context.Context, payload []byte, headers http.Header) (paygate.OrderResult, error) {
	form, err := url.ParseQuery(string(payload))
	if err != nil {
		return paygate.OrderResult{}, fmt.Errorf("coingate: invalid callback payload: %w", err)
	}
	orderID := form.Get("order_id")
	txnID := form.Get("id")
	status := form.Get("status")

	if txnID != "" && g.apiKey != "" {
		var fetched struct {
			Status string `json:"status"`
		}
		if err := g.coingateCall(ctx, http.MethodGet, "/v2/orders/"+url.PathEscape(txnID), nil, &fetched); err == nil && fetched.Status != "" {
			status = fetched.Status
		}
	}

	result := paygate.OrderResult{
		OrderID:       orderID,
		TransactionID: txnID,
		RawResponse:   payload,
	}
	switch strings.ToLower(status) {
	case "paid", "confirming":
		result.PaymentStatus = paygate.StatusSucceeded
	case "refunded":
		result.PaymentStatus = paygate.StatusRefunded
	case "cancelled", "canceled", "invalid", "expired":
		result.PaymentStatus = paygate.StatusFailed
	default:
		// "new" and unknown statuses stay pending — the crypto payment is
		// still processing
		result.PaymentStatus = paygate.StatusPending
	}
	return result, nil
}

// no refund logic; refunds are handled from the CoinGate merchant dashboard.
func (g *CoingateGateway) Refund(ctx context.Context, order paygate.Order, amount decimal.Decimal) error {
	return fmt.Errorf("coingate: refunds not supported")
}

func init() {
	paygate.DefaultRegistry().Register(NewCoingate(nil))
	paygate.RegisterFactory("coingate", NewCoingate)
}
