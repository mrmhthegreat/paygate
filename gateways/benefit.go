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

	"github.com/mrmhthegreat/paygate"
)

// ============================================================
// Benefit (Bahrain) — implemented over Checkout.com's payment-links API.
// (api.sandbox.checkout.com / api.checkout.com), NOT benefit.bh.
// ============================================================

// BenefitGateway implements paygate.PaymentGateway for Benefit (BenefitPay).
type BenefitGateway struct {
	profileID string // Checkout.com processing channel id
	serverKey string // Checkout.com secret key (Bearer auth)
	mode      string // "sandbox" or "live"
}

// NewBenefit constructs a BenefitGateway from the merchant's stored settings.
//
// Settings keys:
//
//	profile_id — Checkout.com processing channel id
//	server_key — Checkout.com secret/server key (sent as Bearer)
//	mode       — "sandbox" or "live"
func NewBenefit(settings map[string]string) paygate.PaymentGateway {
	g := &BenefitGateway{mode: "sandbox"}
	if settings != nil {
		g.profileID = settings["profile_id"]
		g.serverKey = settings["server_key"]
		if m := settings["mode"]; m != "" {
			g.mode = m
		}
	}
	return g
}

func (g *BenefitGateway) Name() string { return "benefit" }

// benefitSandboxAPIBase / benefitLiveAPIBase are the Checkout.com API hosts
// per mode, overridable for tests.
var (
	benefitSandboxAPIBase = "https://api.sandbox.checkout.com"
	benefitLiveAPIBase    = "https://api.checkout.com"
)

// benefitAPIBase returns the Checkout.com host for the configured mode.
func (g *BenefitGateway) benefitAPIBase() string {
	if g.mode == "live" {
		return benefitLiveAPIBase
	}
	return benefitSandboxAPIBase
}

// benefitLinkRequest is the POST /payment-links body.
type benefitLinkRequest struct {
	Amount              int64               `json:"amount"`
	Currency            string              `json:"currency"`
	Reference           string              `json:"reference"`
	Description         string              `json:"description,omitempty"`
	ProcessingChannelID string              `json:"processing_channel_id,omitempty"`
	Customer            benefitLinkCustomer `json:"customer"`
	Billing             benefitLinkBilling  `json:"billing"`
	ReturnURL           string              `json:"return_url,omitempty"`
}

// benefitLinkCustomer carries the buyer data (the built-in defaults "Customer" /
// "customer@example.com").
type benefitLinkCustomer struct {
	Name  string `json:"name"`
	Email string `json:"email"`
}

type benefitLinkBilling struct {
	Address struct {
		Country string `json:"country"`
	} `json:"address"`
}

// benefitLinkResponse is the /payment-links reply subset we read.
type benefitLinkResponse struct {
	ID     string `json:"id"`
	Status string `json:"status"`
	Links  struct {
		Redirect struct {
			Href string `json:"href"`
		} `json:"redirect"`
		Payment struct {
			Href string `json:"href"`
		} `json:"payment"`
	} `json:"_links"`
}

// benefitCall performs one Bearer-auth REST call against the Checkout.com
func (g *BenefitGateway) benefitCall(ctx context.Context, method, path string, body any, out any) error {
	var reader io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return fmt.Errorf("benefit: %w", err)
		}
		reader = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, g.benefitAPIBase()+path, reader)
	if err != nil {
		return fmt.Errorf("benefit: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+g.serverKey)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := doHTTP(req)
	if err != nil {
		return fmt.Errorf("benefit: http: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode >= 400 {
		return fmt.Errorf("benefit: Checkout.com API error: %s: %s",
			resp.Status, truncate(string(respBody), 300))
	}
	if out != nil && len(respBody) > 0 {
		if err := json.Unmarshal(respBody, out); err != nil {
			return fmt.Errorf("benefit: decode response: %w", err)
		}
	}
	return nil
}

// CreateCheckout creates a Checkout.com payment link and returns its
// redirect URL.
//
// server_key); the flow redirects to _links.redirect.href and stores
// we use our order id so the webhook can map back to the order row.)
func (g *BenefitGateway) CreateCheckout(ctx context.Context, order paygate.Order) (string, error) {
	if g.profileID == "" || g.serverKey == "" {
		return "", fmt.Errorf("benefit: profile_id and server_key required")
	}
	if order.Amount.LessThanOrEqual(decimal.Zero) {
		return "", fmt.Errorf("benefit: amount must be positive")
	}
	returnURL := firstNonEmpty(order.RedirectURL, order.WebhookURL)

	customer := benefitLinkCustomer{Name: order.CustomerName, Email: order.CustomerEmail}
	if customer.Name == "" {
		customer.Name = "Customer"
	}
	if customer.Email == "" {
		customer.Email = "customer@example.com"
	}
	reqBody := benefitLinkRequest{
		Amount:              paygate.MinorUnits(order.Amount, order.Currency),
		Currency:            order.Currency,
		Reference:           order.OrderID,
		Description:         order.Description,
		ProcessingChannelID: g.profileID,
		Customer:            customer,
		ReturnURL:           returnURL,
	}
	reqBody.Billing.Address.Country = "BH" // BH billing country is fixed

	var out benefitLinkResponse
	if err := g.benefitCall(ctx, http.MethodPost, "/payment-links", reqBody, &out); err != nil {
		return "", err
	}
	link := out.Links.Redirect.Href
	if link == "" {
		link = out.Links.Payment.Href
	}
	if link == "" {
		return "", fmt.Errorf("benefit: payment link redirect URL missing in response")
	}
	return link, nil
}

// benefitStatus maps a Checkout.com payment status, or a payment link status,
// to ours. "Authorized" stays pending until the capture.
func benefitStatus(status string) string {
	switch status {
	case "Captured", "Partially Captured", "Paid", "Payment Received":
		return paygate.StatusSucceeded
	case "Refunded", "Partially Refunded":
		return paygate.StatusRefunded
	case "Declined", "Expired", "Canceled", "Cancelled", "Voided":
		return paygate.StatusFailed
	}
	return paygate.StatusPending
}

// HandleWebhook takes only the id from the Checkout.com event and reads the
// payment (or payment link, for pl_ ids) back from the API, which supplies
// the status and our order id.
func (g *BenefitGateway) HandleWebhook(ctx context.Context, payload []byte, headers http.Header) (paygate.OrderResult, error) {
	if g.serverKey == "" {
		return paygate.OrderResult{}, fmt.Errorf("benefit: server_key not configured")
	}
	var hook struct {
		Data struct {
			ID string `json:"id"`
		} `json:"data"`
	}
	if err := json.Unmarshal(payload, &hook); err != nil {
		return paygate.OrderResult{}, fmt.Errorf("benefit: invalid webhook payload: %w", err)
	}
	id := hook.Data.ID
	if id == "" {
		return paygate.OrderResult{}, fmt.Errorf("benefit: webhook payload missing id")
	}
	path := "/payments/"
	if strings.HasPrefix(id, "pl_") {
		path = "/payment-links/"
	}
	var payment struct {
		Status    string `json:"status"`
		Reference string `json:"reference"`
	}
	if err := g.benefitCall(ctx, http.MethodGet, path+url.PathEscape(id), nil, &payment); err != nil {
		return paygate.OrderResult{}, err
	}
	if payment.Reference == "" {
		return paygate.OrderResult{}, fmt.Errorf("benefit: payment %s has no reference: %w", id, paygate.ErrIgnored)
	}
	return paygate.OrderResult{
		OrderID:       payment.Reference,
		PaymentStatus: benefitStatus(payment.Status),
		TransactionID: id,
		RawResponse:   payload,
	}, nil
}

// Refund issues a refund via Checkout.com's payments API:
// POST /payments/{payment_id}/refunds with {amount, reference} (Bearer
// public REST API.
func (g *BenefitGateway) Refund(ctx context.Context, order paygate.Order, amount decimal.Decimal) error {
	if g.serverKey == "" {
		return fmt.Errorf("benefit: server_key required")
	}
	paymentID := order.TransactionID
	if paymentID == "" {
		return fmt.Errorf("benefit: transaction id required for refund")
	}
	if amount.LessThanOrEqual(decimal.Zero) {
		amount = order.Amount // full refund
	}
	reqBody := struct {
		Amount    int64  `json:"amount"`
		Reference string `json:"reference,omitempty"`
	}{
		Amount:    paygate.MinorUnits(amount, order.Currency),
		Reference: order.OrderID,
	}
	var out struct {
		Reference string `json:"reference"`
		ActionID  string `json:"action_id"`
	}
	return g.benefitCall(ctx, http.MethodPost,
		"/payments/"+url.PathEscape(paymentID)+"/refunds", reqBody, &out)
}

func init() {
	paygate.DefaultRegistry().Register(NewBenefit(nil))
	paygate.RegisterFactory("benefit", NewBenefit)
}
