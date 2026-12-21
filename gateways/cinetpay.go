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
// CinetPay (Côte d'Ivoire / West Africa)
// HTTP client only — the v2 JSON API (POST /v2/payment, /v2/payment/check).
// ============================================================

// CinetpayGateway implements paygate.PaymentGateway for CinetPay.
type CinetpayGateway struct {
	siteID string
	apiKey string
}

// NewCinetpay constructs a CinetpayGateway from the merchant's stored settings.
//
// Settings keys:
//
//	site_id  — CinetPay site ID
//	api_key  — CinetPay API key
func NewCinetpay(settings map[string]string) paygate.PaymentGateway {
	g := &CinetpayGateway{}
	if settings != nil {
		g.siteID = settings["site_id"]
		g.apiKey = settings["api_key"]
	}
	return g
}

func (g *CinetpayGateway) Name() string { return "cinetpay" }

// cinetpayAPIBase is overridable for tests.
var cinetpayAPIBase = "https://api-checkout.cinetpay.com"

// cinetpayCheckoutRequest is the POST /v2/payment body.
type cinetpayCheckoutRequest struct {
	APIKey          string `json:"apikey"`
	SiteID          string `json:"site_id"`
	TransactionID   string `json:"transaction_id"`
	Amount          int64  `json:"amount"`
	Currency        string `json:"currency"`
	Description     string `json:"description"`
	ReturnURL       string `json:"return_url"`
	NotifyURL       string `json:"notify_url"`
	Channels        string `json:"channels"`
	CustomerName    string `json:"customer_name"`
	CustomerSurname string `json:"customer_surname"`
	CustomerEmail   string `json:"customer_email"`
	CustomerPhone   string `json:"customer_phone_number"`
	CustomerAddress string `json:"customer_address"`
	CustomerCity    string `json:"customer_city"`
	CustomerCountry string `json:"customer_country"`
	CustomerState   string `json:"customer_state"`
	CustomerZip     string `json:"customer_zip_code"`
}

// cinetpayCheckRequest is the POST /v2/payment/check body.
type cinetpayCheckRequest struct {
	APIKey        string `json:"apikey"`
	SiteID        string `json:"site_id"`
	TransactionID string `json:"transaction_id"`
}

// cinetpayCheckoutResponse is the /v2/payment reply subset we read.
type cinetpayCheckoutResponse struct {
	Code        string `json:"code"`
	Message     string `json:"message"`
	Description string `json:"description"`
	Data        struct {
		PaymentURL   string `json:"payment_url"`
		PaymentToken string `json:"payment_token"`
	} `json:"data"`
}

// cinetpayCheckResponse is the /v2/payment/check reply subset we read.
type cinetpayCheckResponse struct {
	Code        string `json:"code"`
	Message     string `json:"message"`
	Description string `json:"description"`
	Data        struct {
		Status     string     `json:"status"`
		OperatorID flexString `json:"operator_id"`
	} `json:"data"`
}

// cinetpayCall posts one JSON request to the CinetPay v2 API.
// the description field is surfaced on failure.
func (g *CinetpayGateway) cinetpayCall(ctx context.Context, path string, body any, out any) error {
	b, err := json.Marshal(body)
	if err != nil {
		return fmt.Errorf("cinetpay: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, cinetpayAPIBase+path, bytes.NewReader(b))
	if err != nil {
		return fmt.Errorf("cinetpay: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	resp, err := doHTTP(req)
	if err != nil {
		return fmt.Errorf("cinetpay: CinetPay API connection error: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusCreated {
		msg := truncate(string(respBody), 300)
		var errOut struct {
			Description string `json:"description"`
		}
		if json.Unmarshal(respBody, &errOut) == nil && errOut.Description != "" {
			msg = errOut.Description
		}
		return fmt.Errorf("cinetpay: CinetPay API error: HTTP %d: %s", resp.StatusCode, msg)
	}
	if out != nil && len(respBody) > 0 {
		if err := json.Unmarshal(respBody, out); err != nil {
			return fmt.Errorf("cinetpay: invalid response from CinetPay API: %w", err)
		}
	}
	return nil
}

// cinetpayAmount returns the amount in whole currency units, which is all
// CinetPay accepts. A fraction is an error rather than a silently different
// charge.
func cinetpayAmount(amount decimal.Decimal) (int64, error) {
	if !amount.Equal(amount.Truncate(0)) {
		return 0, fmt.Errorf("cinetpay: amount %s must be a whole number", amount)
	}
	return amount.IntPart(), nil
}

// cinetpayCustomer splits the name and fills in the customer details CinetPay
// insists on.
func cinetpayCustomer(name, email string) (first, last, mail, phone string) {
	first, last = "Customer", "User"
	if trimmed := strings.TrimSpace(name); trimmed != "" {
		parts := strings.SplitN(trimmed, " ", 2)
		first = parts[0]
		if len(parts) > 1 && strings.TrimSpace(parts[1]) != "" {
			last = parts[1]
		}
	}
	mail = "customer@example.com"
	if trimmed := strings.TrimSpace(email); trimmed != "" {
		mail = trimmed
	}
	phone = "+2250000000"
	return first, last, mail, phone
}

// CreateCheckout initializes a CinetPay checkout and returns the payment URL.
//
// transaction id (time()_uniqid) and resolves the order via the notify URL's
// query params; our webhook only sees the POST body, so the order id is used
// as transaction_id (the cpm_trans_id echoed back on notify).
func (g *CinetpayGateway) CreateCheckout(ctx context.Context, order paygate.Order) (string, error) {
	if g.siteID == "" || g.apiKey == "" {
		return "", fmt.Errorf("cinetpay: site_id and api_key required")
	}
	if order.Amount.LessThanOrEqual(decimal.Zero) {
		return "", fmt.Errorf("cinetpay: amount must be positive")
	}
	returnURL := order.RedirectURL
	if returnURL == "" {
		returnURL = order.WebhookURL
	}
	notifyURL := order.WebhookURL
	if notifyURL == "" {
		notifyURL = returnURL
	}
	description := order.Description
	if description == "" {
		description = "Payment"
	}
	amount, err := cinetpayAmount(order.Amount)
	if err != nil {
		return "", err
	}
	first, last, mail, phone := cinetpayCustomer(order.CustomerName, order.CustomerEmail)

	reqBody := cinetpayCheckoutRequest{
		APIKey:          g.apiKey,
		SiteID:          g.siteID,
		TransactionID:   order.OrderID,
		Amount:          amount,
		Currency:        order.Currency,
		Description:     description,
		ReturnURL:       returnURL,
		NotifyURL:       notifyURL,
		Channels:        "ALL",
		CustomerName:    first,
		CustomerSurname: last,
		CustomerEmail:   mail,
		CustomerPhone:   firstNonEmpty(order.CustomerPhone, phone),
		CustomerAddress: "Default Address",
		CustomerCity:    "Abidjan",
		CustomerCountry: "CI",
		CustomerState:   "AB",
		CustomerZip:     "00000",
	}

	var out cinetpayCheckoutResponse
	if err := g.cinetpayCall(ctx, "/v2/payment", reqBody, &out); err != nil {
		return "", err
	}
	if out.Data.PaymentURL == "" {
		msg := out.Description
		if msg == "" {
			msg = out.Message
		}
		if msg == "" {
			msg = "payment_url missing in response"
		}
		return "", fmt.Errorf("cinetpay: %s", msg)
	}
	return out.Data.PaymentURL, nil
}

// HandleWebhook parses the form-encoded CinetPay notification
// (cpm_trans_id et al.) and re-verifies the payment with the check API,
// checkPaymentStatus() (POST /v2/payment/check) and
// whose data.status decides: ACCEPTED, REFUSED, or still waiting.
func (g *CinetpayGateway) HandleWebhook(ctx context.Context, payload []byte, headers http.Header) (paygate.OrderResult, error) {
	if g.siteID == "" || g.apiKey == "" {
		return paygate.OrderResult{}, fmt.Errorf("cinetpay: site_id and api_key required")
	}
	form, err := url.ParseQuery(string(payload))
	if err != nil {
		return paygate.OrderResult{}, fmt.Errorf("cinetpay: invalid callback payload: %w", err)
	}
	transactionID := form.Get("cpm_trans_id")
	if transactionID == "" {
		transactionID = form.Get("transaction_id")
	}
	if transactionID == "" {
		return paygate.OrderResult{}, fmt.Errorf("cinetpay: missing cpm_trans_id in callback")
	}

	var check cinetpayCheckResponse
	if err := g.cinetpayCall(ctx, "/v2/payment/check", cinetpayCheckRequest{
		APIKey:        g.apiKey,
		SiteID:        g.siteID,
		TransactionID: transactionID,
	}, &check); err != nil {
		return paygate.OrderResult{}, err
	}

	status := paygate.StatusPending // WAITING_FOR_CUSTOMER and the like
	switch check.Data.Status {
	case "ACCEPTED":
		status = paygate.StatusSucceeded
	case "REFUSED":
		status = paygate.StatusFailed
	}
	return paygate.OrderResult{
		OrderID:       transactionID,
		PaymentStatus: status,
		TransactionID: firstNonEmpty(string(check.Data.OperatorID), transactionID),
		RawResponse:   payload,
	}, nil
}

// Refund — CinetPay exposes no public refund REST API;
// refunds are processed manually from the merchant dashboard.
func (g *CinetpayGateway) Refund(ctx context.Context, order paygate.Order, amount decimal.Decimal) error {
	return refundUnsupported("cinetpay")
}

func init() {
	paygate.DefaultRegistry().Register(NewCinetpay(nil))
	paygate.RegisterFactory("cinetpay", NewCinetpay)
}
