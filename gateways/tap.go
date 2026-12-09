package gateways

import (
	"bytes"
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
// Tap (Middle East — Kuwait/KSA)
// HTTP client only.
// ============================================================

// TapGateway implements paygate.PaymentGateway for Tap.
type TapGateway struct {
	secretKey      string // sk_live_... / sk_test_...
	publishableKey string // pk_live_... / pk_test_...
}

// NewTap constructs a TapGateway from the merchant's stored settings.
//
// Settings keys:
//
//	secret_key      — Tap secret key
//	publishable_key — Tap publishable key
//	enabled         — "1" / "0"
func NewTap(settings map[string]string) paygate.PaymentGateway {
	g := &TapGateway{}
	if settings != nil {
		g.secretKey = settings["secret_key"]
		g.publishableKey = settings["publishable_key"]
	}
	return g
}

func (g *TapGateway) Name() string { return "tap" }

// tapAPIBase is overridable for tests.
var tapAPIBase = "https://api.tap.company/v2"

// tapCall performs one bearer-auth JSON REST call against the Tap API
// .
func (g *TapGateway) tapCall(ctx context.Context, method, path string, body any, out any) error {
	var reader io.Reader
	if body != nil {
		buf, err := json.Marshal(body)
		if err != nil {
			return fmt.Errorf("tap: encode request: %w", err)
		}
		reader = bytes.NewReader(buf)
	}
	req, err := http.NewRequestWithContext(ctx, method, tapAPIBase+path, reader)
	if err != nil {
		return fmt.Errorf("tap: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+g.secretKey)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := sharedHTTPClient.Do(req)
	if err != nil {
		return fmt.Errorf("tap: http: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode >= 400 {
		return fmt.Errorf("tap: API returned %s: %s", resp.Status, truncate(string(respBody), 300))
	}
	if out != nil && len(respBody) > 0 {
		if err := json.Unmarshal(respBody, out); err != nil {
			return fmt.Errorf("tap: decode response: %w", err)
		}
	}
	return nil
}

// tapCharge is the subset of a Tap charge object we read.
type tapCharge struct {
	ID       string `json:"id"`
	Object   string `json:"object"`
	Status   string `json:"status"`
	Metadata struct {
		UDF1 string `json:"udf1"`
	} `json:"metadata"`
	Reference struct {
		Order       string `json:"order"`
		Transaction string `json:"transaction"`
	} `json:"reference"`
}

// tapChargeResponse is the create-charge response plus transaction.url.
type tapChargeResponse struct {
	tapCharge
	Transaction struct {
		URL string `json:"url"`
	} `json:"transaction"`
	Errors []struct {
		Code        string `json:"code"`
		Description string `json:"description"`
	} `json:"errors"`
}

// CreateCheckout creates a Tap charge and returns the redirect URL.
// POST /v2/charges (Bearer secret key); response.transaction.url is the
// hosted payment page the customer is redirected to.
func (g *TapGateway) CreateCheckout(ctx context.Context, order paygate.Order) (string, error) {
	if g.secretKey == "" {
		return "", fmt.Errorf("tap: secret_key required")
	}
	if order.Amount.LessThanOrEqual(decimal.Zero) {
		return "", fmt.Errorf("tap: amount must be greater than 0")
	}
	if order.CustomerEmail == "" || order.CustomerName == "" {
		return "", fmt.Errorf("tap: customer first_name and email are required")
	}
	redirectURL := order.RedirectURL
	if redirectURL == "" {
		redirectURL = order.WebhookURL
	}
	postURL := order.WebhookURL
	if postURL == "" {
		postURL = order.RedirectURL
	}
	// Tap receipt shows a proper last name as well.
	firstName, lastName := order.CustomerName, ""
	if i := strings.IndexAny(order.CustomerName, " \t"); i > 0 {
		firstName, lastName = order.CustomerName[:i], order.CustomerName[i+1:]
	}

	var payload struct {
		Amount       json.RawMessage `json:"amount"`
		Currency     string          `json:"currency"`
		ThreeDSecure bool            `json:"threeDSecure"`
		SaveCard     bool            `json:"save_card"`
		Description  string          `json:"description,omitempty"`
		Metadata     struct {
			UDF1 string `json:"udf1"`
			UDF2 string `json:"udf2"`
		} `json:"metadata"`
		Reference struct {
			Transaction string `json:"transaction"`
			Order       string `json:"order"`
		} `json:"reference"`
		Receipt struct {
			Email bool `json:"email"`
			SMS   bool `json:"sms"`
		} `json:"receipt"`
		Customer struct {
			FirstName string `json:"first_name"`
			LastName  string `json:"last_name,omitempty"`
			Email     string `json:"email"`
		} `json:"customer"`
		Source struct {
			ID string `json:"id"`
		} `json:"source"`
		Post struct {
			URL string `json:"url"`
		} `json:"post"`
		Redirect struct {
			URL string `json:"url"`
		} `json:"redirect"`
	}
	payload.Amount = json.RawMessage(order.Amount.String())
	payload.Currency = order.Currency
	payload.ThreeDSecure = true
	payload.SaveCard = false
	payload.Description = order.Description
	payload.Metadata.UDF1 = order.OrderID
	payload.Metadata.UDF2 = "plan_payment"
	payload.Reference.Transaction = order.OrderID
	payload.Reference.Order = order.OrderID
	payload.Receipt.Email = true
	payload.Receipt.SMS = false
	payload.Customer.FirstName = firstName
	payload.Customer.LastName = lastName
	payload.Customer.Email = order.CustomerEmail
	payload.Source.ID = "src_all"
	payload.Post.URL = postURL
	payload.Redirect.URL = redirectURL

	var out tapChargeResponse
	if err := g.tapCall(ctx, http.MethodPost, "/charges", &payload, &out); err != nil {
		return "", err
	}
	if len(out.Errors) > 0 {
		return "", fmt.Errorf("tap: %s", out.Errors[0].Description)
	}
	if out.Transaction.URL == "" {
		return "", fmt.Errorf("tap: transaction url missing in charge response")
	}
	return out.Transaction.URL, nil
}

// HandleWebhook processes Tap's async callback: either the JSON charge object
// Tap POSTs to the "post" url, or the form-encoded redirect carrying tap_id.
// only trusts status CAPTURED; this adapter performs that same
// server-to-server verification.
func (g *TapGateway) HandleWebhook(ctx context.Context, payload []byte, headers http.Header) (paygate.OrderResult, error) {
	if g.secretKey == "" {
		return paygate.OrderResult{}, fmt.Errorf("tap: secret_key required for verification")
	}
	chargeID := ""
	trimmed := bytes.TrimSpace(payload)
	if len(trimmed) > 0 && trimmed[0] == '{' {
		var body struct {
			ID string `json:"id"`
		}
		if err := json.Unmarshal(trimmed, &body); err != nil {
			return paygate.OrderResult{}, fmt.Errorf("tap: invalid webhook payload: %w", err)
		}
		chargeID = body.ID
	} else {
		form, err := url.ParseQuery(string(trimmed))
		if err != nil {
			return paygate.OrderResult{}, fmt.Errorf("tap: invalid callback payload: %w", err)
		}
		chargeID = form.Get("tap_id")
		if chargeID == "" {
			chargeID = form.Get("id")
		}
	}
	if chargeID == "" {
		return paygate.OrderResult{}, fmt.Errorf("tap: charge id missing in callback payload")
	}

	charge, err := g.tapGetCharge(ctx, chargeID)
	if err != nil {
		return paygate.OrderResult{}, err
	}
	status := paygate.StatusPending
	switch strings.ToUpper(charge.Status) {
	case "CAPTURED":
		status = paygate.StatusSucceeded
	case "DECLINED", "FAILED":
		status = paygate.StatusFailed
	}
	orderID := charge.Reference.Order
	if orderID == "" {
		orderID = charge.Reference.Transaction
	}
	if orderID == "" {
		orderID = charge.Metadata.UDF1
	}
	return paygate.OrderResult{
		OrderID:       orderID,
		PaymentStatus: status,
		TransactionID: charge.ID,
		RawResponse:   payload,
	}, nil
}

func (g *TapGateway) tapGetCharge(ctx context.Context, chargeID string) (*tapCharge, error) {
	var charge tapCharge
	if err := g.tapCall(ctx, http.MethodGet, "/charges/"+url.PathEscape(chargeID), nil, &charge); err != nil {
		return nil, err
	}
	if charge.Object != "" && charge.Object != "charge" {
		return nil, fmt.Errorf("tap: invalid charge response for %s", chargeID)
	}
	return &charge, nil
}

// TapController — implemented per Tap's documented API:
// POST /v2/refunds {charge_id, amount, currency, reason} (Bearer secret key).
func (g *TapGateway) Refund(ctx context.Context, order paygate.Order, amount decimal.Decimal) error {
	if g.secretKey == "" {
		return fmt.Errorf("tap: secret_key required")
	}
	chargeID := order.TransactionID
	if chargeID == "" {
		return fmt.Errorf("tap: no charge id known for order %s", order.OrderID)
	}
	refundAmount := amount
	if !refundAmount.GreaterThan(decimal.Zero) {
		// Full refund of the original charge amount.
		refundAmount = order.Amount
	}
	var body struct {
		ChargeID string          `json:"charge_id"`
		Amount   json.RawMessage `json:"amount"`
		Currency string          `json:"currency"`
		Reason   string          `json:"reason,omitempty"`
	}
	body.ChargeID = chargeID
	body.Amount = json.RawMessage(refundAmount.String())
	body.Currency = order.Currency
	body.Reason = "refund"

	var out struct {
		ID     string `json:"id"`
		Status string `json:"status"`
		Errors []struct {
			Description string `json:"description"`
		} `json:"errors"`
	}
	if err := g.tapCall(ctx, http.MethodPost, "/refunds", &body, &out); err != nil {
		return err
	}
	if len(out.Errors) > 0 {
		return fmt.Errorf("tap: refund failed: %s", out.Errors[0].Description)
	}
	if out.ID == "" {
		return fmt.Errorf("tap: refund response missing refund id")
	}
	return nil
}

func init() {
	paygate.DefaultRegistry().Register(NewTap(nil))
	paygate.RegisterFactory("tap", NewTap)
}
