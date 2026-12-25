package gateways

import (
	"bytes"
	"context"
	"encoding/base64"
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
// Iyzipay (Turkey)
// HTTP client only — hosted checkout form, signed with IYZWSv2.
// ============================================================

// IyzipayGateway implements paygate.PaymentGateway for Iyzipay.
type IyzipayGateway struct {
	apiKey    string
	secretKey string
	mode      string // "sandbox" or "live"
}

// NewIyzipay constructs an IyzipayGateway from the merchant's stored settings.
//
// Settings keys:
//
//	api_key     — Iyzipay API key
//	secret_key  — Iyzipay secret key
//	mode        — "sandbox" or "live"
func NewIyzipay(settings map[string]string) paygate.PaymentGateway {
	g := &IyzipayGateway{mode: "sandbox"}
	if settings != nil {
		g.apiKey = settings["api_key"]
		g.secretKey = settings["secret_key"]
		if m := settings["mode"]; m != "" {
			g.mode = m
		}
	}
	return g
}

func (g *IyzipayGateway) Name() string { return "iyzipay" }

// iyzipayLiveAPIBase / iyzipaySandboxAPIBase are overridable for tests.
var (
	iyzipayLiveAPIBase    = "https://api.iyzipay.com"
	iyzipaySandboxAPIBase = "https://sandbox-api.iyzipay.com"
)

// iyzipayBase picks the API host for the configured mode.
func (g *IyzipayGateway) iyzipayBase() string {
	if g.mode == "sandbox" {
		return iyzipaySandboxAPIBase
	}
	return iyzipayLiveAPIBase
}

type iyzipayBuyer struct {
	ID                  string `json:"id"`
	Name                string `json:"name"`
	Surname             string `json:"surname"`
	IdentityNumber      string `json:"identityNumber"`
	Email               string `json:"email"`
	GsmNumber           string `json:"gsmNumber"`
	RegistrationDate    string `json:"registrationDate"`
	LastLoginDate       string `json:"lastLoginDate"`
	RegistrationAddress string `json:"registrationAddress"`
	City                string `json:"city"`
	Country             string `json:"country"`
	ZipCode             string `json:"zipCode"`
	IP                  string `json:"ip"`
}

type iyzipayAddress struct {
	Address     string `json:"address"`
	ZipCode     string `json:"zipCode"`
	ContactName string `json:"contactName"`
	City        string `json:"city"`
	Country     string `json:"country"`
}

// iyzipayBasketItem follows the SDK's BasketItem model
type iyzipayBasketItem struct {
	ID        string `json:"id"`
	Price     string `json:"price"`
	Name      string `json:"name"`
	Category1 string `json:"category1"`
	Category2 string `json:"category2"`
	ItemType  string `json:"itemType"`
}

// iyzipayCheckoutFormRequest is the JSON body of
type iyzipayCheckoutFormRequest struct {
	Locale              string              `json:"locale"`
	ConversationID      string              `json:"conversationId"`
	BasketID            string              `json:"basketId"`
	Price               string              `json:"price"`
	PaidPrice           string              `json:"paidPrice"`
	PaymentGroup        string              `json:"paymentGroup"`
	Buyer               iyzipayBuyer        `json:"buyer"`
	ShippingAddress     iyzipayAddress      `json:"shippingAddress"`
	BillingAddress      iyzipayAddress      `json:"billingAddress"`
	BasketItems         []iyzipayBasketItem `json:"basketItems"`
	CallbackURL         string              `json:"callbackUrl"`
	Currency            string              `json:"currency"`
	EnabledInstallments []int               `json:"enabledInstallments"`
}

// iyzipayFormatPrice keeps at least one decimal digit and drops trailing zeros:
// "10" → "10.0", "10.50" → "10.5".
func iyzipayFormatPrice(d decimal.Decimal) string {
	s := d.String()
	if !strings.Contains(s, ".") {
		return s + ".0"
	}
	s = strings.TrimRight(s, "0")
	if strings.HasSuffix(s, ".") {
		s += "0"
	}
	return s
}

// iyzipayCall performs one JSON POST signed with iyzico's IYZWSv2 scheme:
//
//	signature     = hex(HMAC-SHA256(randomKey + uri path + body, secretKey))
//	Authorization = "IYZWSv2 " + base64("apiKey:..&randomKey:..&signature:..")
func (g *IyzipayGateway) iyzipayCall(ctx context.Context, path string, in, out any) error {
	body, err := json.Marshal(in)
	if err != nil {
		return fmt.Errorf("iyzipay: encode request: %w", err)
	}
	rnd := randomHex(8)
	auth := "apiKey:" + g.apiKey + "&randomKey:" + rnd + "&signature:" +
		hex.EncodeToString(hmacSHA256(g.secretKey, rnd+path+string(body)))

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, g.iyzipayBase()+path, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "IYZWSv2 "+base64.StdEncoding.EncodeToString([]byte(auth)))
	req.Header.Set("x-iyzi-rnd", rnd)
	resp, err := doHTTP(req)
	if err != nil {
		return fmt.Errorf("iyzipay: http: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	// Errors are described in the JSON body whatever the HTTP status is.
	if err := json.Unmarshal(respBody, out); err != nil {
		return fmt.Errorf("iyzipay: decode response (%s): %w", resp.Status, err)
	}
	return nil
}

// CreateCheckout initializes an Iyzipay checkout form and returns the hosted
// payment page URL.
// POST /payment/iyzipos/checkoutform/initialize/auth/ecom with locale=en,
// price, paidPrice, paymentGroup=PRODUCT, buyer, shippingAddress,
// billingAddress, basketItems, callbackUrl, currency and
// enabledInstallments=[1]; the customer is redirected to
// paymentPageUrl.
func (g *IyzipayGateway) CreateCheckout(ctx context.Context, order paygate.Order) (string, error) {
	if g.apiKey == "" || g.secretKey == "" {
		return "", fmt.Errorf("iyzipay: api_key and secret_key required")
	}
	if order.Amount.LessThanOrEqual(decimal.Zero) {
		return "", fmt.Errorf("iyzipay: price must be greater than 0")
	}

	price := iyzipayFormatPrice(order.Amount)

	if order.CustomerEmail == "" {
		return "", fmt.Errorf("iyzipay: customer email required")
	}
	callbackURL := firstNonEmpty(order.WebhookURL, order.RedirectURL)
	name, surname := splitName(firstNonEmpty(order.CustomerName, "Customer"))
	surname = firstNonEmpty(surname, name)
	// iyzico requires buyer details that paygate.Order does not carry, so
	// these are placeholders.
	buyer := iyzipayBuyer{
		ID:                  order.OrderID,
		Name:                name,
		Surname:             surname,
		IdentityNumber:      "11111111111",
		Email:               order.CustomerEmail,
		GsmNumber:           firstNonEmpty(order.CustomerPhone, "+905555555555"),
		RegistrationDate:    "2023-04-21 15:12:09",
		LastLoginDate:       "2023-03-05 12:43:35",
		RegistrationAddress: "Default Address",
		City:                "Istanbul",
		Country:             "Turkey",
		ZipCode:             "34000",
		IP:                  "127.0.0.1",
	}
	address := iyzipayAddress{
		Address:     "Default Address",
		ZipCode:     "34000",
		ContactName: firstNonEmpty(order.CustomerName, name),
		City:        "Istanbul",
		Country:     "Turkey",
	}
	productName := order.Description
	if productName == "" {
		productName = "Subscription"
	}
	item := iyzipayBasketItem{
		ID:        "BI101",
		Price:     price,
		Name:      productName,
		Category1: "Product",
		Category2: "Payment",
		ItemType:  "PHYSICAL",
	}

	body := iyzipayCheckoutFormRequest{
		Locale:              "en",
		ConversationID:      order.OrderID,
		BasketID:            order.OrderID, // returned by the result API
		Price:               price,
		PaidPrice:           price,
		PaymentGroup:        "PRODUCT",
		Buyer:               buyer,
		ShippingAddress:     address,
		BillingAddress:      address,
		BasketItems:         []iyzipayBasketItem{item},
		CallbackURL:         callbackURL,
		Currency:            order.Currency,
		EnabledInstallments: []int{1},
	}
	var out struct {
		Status              string `json:"status"`
		ErrorMessage        string `json:"errorMessage"`
		Token               string `json:"token"`
		CheckoutFormContent string `json:"checkoutFormContent"`
		PaymentPageURL      string `json:"paymentPageUrl"`
	}
	if err := g.iyzipayCall(ctx, "/payment/iyzipos/checkoutform/initialize/auth/ecom", body, &out); err != nil {
		return "", err
	}
	if out.Status != "success" {
		msg := out.ErrorMessage
		if msg == "" {
			msg = "checkout form initialization failed"
		}
		return "", fmt.Errorf("iyzipay: %s", truncate(msg, 300))
	}
	// create Iyzipay checkout form".
	if out.PaymentPageURL == "" {
		return "", fmt.Errorf("iyzipay: failed to create Iyzipay checkout form")
	}
	return out.PaymentPageURL, nil
}

// HandleWebhook takes the token iyzico posts through the customer's browser
// and fetches the result from the API, which supplies the status and our order
// id (basketId).
func (g *IyzipayGateway) HandleWebhook(ctx context.Context, payload []byte, headers http.Header) (paygate.OrderResult, error) {
	if g.apiKey == "" || g.secretKey == "" {
		return paygate.OrderResult{}, fmt.Errorf("iyzipay: api_key and secret_key required")
	}
	form, err := url.ParseQuery(string(payload))
	if err != nil {
		return paygate.OrderResult{}, fmt.Errorf("iyzipay: invalid callback payload: %w", err)
	}
	token := form.Get("token")
	if token == "" {
		return paygate.OrderResult{}, fmt.Errorf("iyzipay: token missing in callback")
	}
	var out struct {
		Status           string     `json:"status"`
		PaymentStatus    string     `json:"paymentStatus"`
		ErrorMessage     string     `json:"errorMessage"`
		BasketID         string     `json:"basketId"`
		PaymentID        flexString `json:"paymentId"`
		ItemTransactions []struct {
			PaymentTransactionID flexString `json:"paymentTransactionId"`
		} `json:"itemTransactions"`
	}
	if err := g.iyzipayCall(ctx, "/payment/iyzipos/checkoutform/auth/ecom/detail",
		map[string]string{"locale": "en", "token": token}, &out); err != nil {
		return paygate.OrderResult{}, err
	}
	if out.PaymentStatus == "" || out.BasketID == "" {
		return paygate.OrderResult{}, fmt.Errorf("iyzipay: cannot verify payment: %s",
			truncate(firstNonEmpty(out.ErrorMessage, "no payment status returned"), 300))
	}

	status := paygate.StatusPending
	switch out.PaymentStatus {
	case "SUCCESS":
		if out.Status == "success" {
			status = paygate.StatusSucceeded
		}
	case "FAILURE":
		status = paygate.StatusFailed
	}
	txnID := string(out.PaymentID)
	if len(out.ItemTransactions) > 0 {
		// Refunds are made against the basket item, not the payment.
		txnID = firstNonEmpty(string(out.ItemTransactions[0].PaymentTransactionID), txnID)
	}
	return paygate.OrderResult{
		OrderID: out.BasketID, PaymentStatus: status, TransactionID: txnID, RawResponse: payload,
	}, nil
}

// Refund issues a full or partial refund: POST /payment/refund.
// order.TransactionID must be the id from the webhook result.
func (g *IyzipayGateway) Refund(ctx context.Context, order paygate.Order, amount decimal.Decimal) error {
	if g.apiKey == "" || g.secretKey == "" {
		return fmt.Errorf("iyzipay: api_key and secret_key required")
	}
	paymentTransactionID := order.TransactionID
	if paymentTransactionID == "" {
		return fmt.Errorf("iyzipay: no payment transaction id known for order %s", order.OrderID)
	}
	if amount.LessThanOrEqual(decimal.Zero) {
		return fmt.Errorf("iyzipay: refund amount must be positive")
	}
	price := iyzipayFormatPrice(amount)
	ip := "127.0.0.1" // the client IP is not available to the adapter

	body := map[string]string{
		"locale":               "en",
		"conversationId":       order.OrderID,
		"paymentTransactionId": paymentTransactionID,
		"price":                price,
		"ip":                   ip,
		"currency":             order.Currency,
	}
	var out struct {
		Status       string `json:"status"`
		ErrorMessage string `json:"errorMessage"`
	}
	if err := g.iyzipayCall(ctx, "/payment/refund", body, &out); err != nil {
		return err
	}
	if out.Status != "success" {
		msg := out.ErrorMessage
		if msg == "" {
			msg = "refund failed"
		}
		return fmt.Errorf("iyzipay: %s", truncate(msg, 300))
	}
	return nil
}

func init() {
	paygate.DefaultRegistry().Register(NewIyzipay(nil))
	paygate.RegisterFactory("iyzipay", NewIyzipay)
}
