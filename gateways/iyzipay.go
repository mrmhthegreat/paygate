package gateways

import (
	"bytes"
	"context"
	"crypto/sha1"
	"encoding/base64"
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
// Iyzipay (Turkey)
// (RequestStringBuilder, RequestFormatter, HashGenerator,
// HTTP client only — the PKI request strings and the IYZWS authorization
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
//	enabled     — "1" / "0"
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

// are appended as "key=value," (nested models and arrays contribute their
// own bracketed PKI strings), the trailing comma is dropped and the result
// is wrapped in square brackets.
type iyzipayPKIBuilder struct{ parts []string }

func (b *iyzipayPKIBuilder) append(key, value string) *iyzipayPKIBuilder {
	b.parts = append(b.parts, key+"="+value)
	return b
}

// with ", " and wrapped in "key=[...]".
func (b *iyzipayPKIBuilder) appendArray(key string, items []string) *iyzipayPKIBuilder {
	b.parts = append(b.parts, key+"=["+strings.Join(items, ", ")+"]")
	return b
}

func (b *iyzipayPKIBuilder) String() string {
	return "[" + strings.Join(b.parts, ",") + "]"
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

func (b iyzipayBuyer) pkiString() string {
	return (&iyzipayPKIBuilder{}).
		append("id", b.ID).
		append("name", b.Name).
		append("surname", b.Surname).
		append("identityNumber", b.IdentityNumber).
		append("email", b.Email).
		append("gsmNumber", b.GsmNumber).
		append("registrationDate", b.RegistrationDate).
		append("lastLoginDate", b.LastLoginDate).
		append("registrationAddress", b.RegistrationAddress).
		append("city", b.City).
		append("country", b.Country).
		append("zipCode", b.ZipCode).
		append("ip", b.IP).
		String()
}

type iyzipayAddress struct {
	Address     string `json:"address"`
	ZipCode     string `json:"zipCode"`
	ContactName string `json:"contactName"`
	City        string `json:"city"`
	Country     string `json:"country"`
}

func (a iyzipayAddress) pkiString() string {
	return (&iyzipayPKIBuilder{}).
		append("address", a.Address).
		append("zipCode", a.ZipCode).
		append("contactName", a.ContactName).
		append("city", a.City).
		append("country", a.Country).
		String()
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

func (i iyzipayBasketItem) pkiString() string {
	return (&iyzipayPKIBuilder{}).
		append("id", i.ID).
		append("price", i.Price).
		append("name", i.Name).
		append("category1", i.Category1).
		append("category2", i.Category2).
		append("itemType", i.ItemType).
		String()
}

// iyzipayCheckoutFormRequest is the JSON body of
type iyzipayCheckoutFormRequest struct {
	Locale              string              `json:"locale"`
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

// prices keep at least one decimal digit and lose trailing zeros
// ("10" → "10.0", "10.50" → "10.5", "10.00" → "10.0").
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

// derived from the current time, used as the x-iyzi-rnd header value.
func iyzipayRandomString() string {
	s := strconv.FormatInt(time.Now().UnixMicro(), 16)
	for len(s) < 13 {
		s = "0" + s
	}
	return s
}

// iyzipaySplitName follows the provider convention and uses the first word of
// the customer name for both the buyer name and surname.
func iyzipaySplitName(full string) (string, string) {
	fields := strings.Fields(strings.TrimSpace(full))
	if len(fields) == 0 {
		return "", ""
	}
	return fields[0], fields[0]
}

// iyzipayCall performs one IYZWS-authenticated JSON POST against the Iyzipay
//
//	Authorization: IYZWS <apiKey>:<base64(sha1(apiKey + rnd + secretKey +
//	                                   pkiRequestString))>
//
// x-iyzi-client-version identifies the client to the API
//
// where the pkiRequestString is the RequestStringBuilder output for the
func (g *IyzipayGateway) iyzipayCall(ctx context.Context, path string, body []byte, pki string, out any) error {
	rnd := iyzipayRandomString()
	var buf bytes.Buffer
	buf.WriteString(g.apiKey)
	buf.WriteString(rnd)
	buf.WriteString(g.secretKey)
	buf.WriteString(pki)
	digest := sha1.Sum(buf.Bytes())
	auth := "IYZWS " + g.apiKey + ":" + base64.StdEncoding.EncodeToString(digest[:])

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, g.iyzipayBase()+path, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", auth)
	req.Header.Set("x-iyzi-rnd", rnd)
	req.Header.Set("x-iyzi-client-version", "paygate-1.0")
	resp, err := sharedHTTPClient.Do(req)
	if err != nil {
		return fmt.Errorf("iyzipay: http: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	// The bundled SDK never checks HTTP codes, only the JSON "status" field;
	// decode whatever came back and let the caller inspect it.
	if out != nil && len(respBody) > 0 {
		if err := json.Unmarshal(respBody, out); err != nil {
			return fmt.Errorf("iyzipay: decode response (%s): %w", resp.Status, err)
		}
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

	callbackURL := order.WebhookURL
	if order.OrderID != "" {
		sep := "?"
		if strings.Contains(order.WebhookURL, "?") {
			sep = "&"
		}
		callbackURL = order.WebhookURL + sep + "order_id=" + url.QueryEscape(order.OrderID) + "&return_type=success"
	}

	// address, city, country, zipCode; ip comes from the request). The buyer
	// id falls back to the order id because the Go Order carries no user id.
	name, surname := iyzipaySplitName(order.CustomerName)
	if name == "" {
		name = "Customer"
	}
	if surname == "" {
		surname = "Customer"
	}
	buyer := iyzipayBuyer{
		ID:                  order.OrderID,
		Name:                name,
		Surname:             surname,
		IdentityNumber:      "11111111111",
		Email:               order.CustomerEmail,
		GsmNumber:           "+905555555555",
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
		ContactName: name,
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
	// PKI request string, in the exact field order of
	pki := (&iyzipayPKIBuilder{}).
		append("locale", body.Locale).
		append("price", body.Price).
		append("paymentGroup", body.PaymentGroup).
		append("buyer", buyer.pkiString()).
		append("shippingAddress", address.pkiString()).
		append("billingAddress", address.pkiString()).
		appendArray("basketItems", []string{item.pkiString()}).
		append("callbackUrl", body.CallbackURL).
		append("currency", body.Currency).
		append("paidPrice", body.PaidPrice).
		appendArray("enabledInstallments", []string{"1"}).
		String()
	buf, err := json.Marshal(body)
	if err != nil {
		return "", fmt.Errorf("iyzipay: encode request: %w", err)
	}

	var out struct {
		Status              string `json:"status"`
		ErrorMessage        string `json:"errorMessage"`
		Token               string `json:"token"`
		CheckoutFormContent string `json:"checkoutFormContent"`
		PaymentPageURL      string `json:"paymentPageUrl"`
	}
	if err := g.iyzipayCall(ctx, "/payment/iyzipos/checkoutform/initialize/auth/ecom", buf, pki, &out); err != nil {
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

// HandleWebhook retrieves the checkout-form result for the token Iyzipay
// posts back to the callback URL.
// POST /payment/iyzipos/checkoutform/auth/ecom/detail; the order is marked
// succeeded only when status == "success" AND paymentStatus == "SUCCESS"
// this adapter uses the token from the callback form, which is the
// standard checkout-form flow (the token is verified against the API, not
// the callback body).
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
	orderID := form.Get("order_id")

	pki := (&iyzipayPKIBuilder{}).append("token", token).String()
	buf, err := json.Marshal(map[string]string{"token": token})
	if err != nil {
		return paygate.OrderResult{}, err
	}
	var out struct {
		Status        string `json:"status"`
		PaymentStatus string `json:"paymentStatus"`
		Token         string `json:"token"`
		ErrorMessage  string `json:"errorMessage"`
	}
	if err := g.iyzipayCall(ctx, "/payment/iyzipos/checkoutform/auth/ecom/detail", buf, pki, &out); err != nil {
		return paygate.OrderResult{}, err
	}

	if orderID == "" {
		orderID = token
	}
	txnID := token
	if out.Token != "" {
		txnID = out.Token
	}
	status := paygate.StatusFailed
	if out.Status == "success" && out.PaymentStatus == "SUCCESS" {
		status = paygate.StatusSucceeded
	}
	return paygate.OrderResult{
		OrderID:       orderID,
		PaymentStatus: status,
		TransactionID: txnID,
		RawResponse:   payload,
	}, nil
}

// this ports the SDK's public refund endpoint: POST /payment/refund with
// {locale, conversationId, paymentTransactionId, price, ip, currency},
// signed with the same IYZWS scheme and the
// conversationId, paymentTransactionId, price, ip, currency).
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
	pki := (&iyzipayPKIBuilder{}).
		append("locale", body["locale"]).
		append("conversationId", body["conversationId"]).
		append("paymentTransactionId", body["paymentTransactionId"]).
		append("price", body["price"]).
		append("ip", body["ip"]).
		append("currency", body["currency"]).
		String()
	buf, err := json.Marshal(body)
	if err != nil {
		return err
	}
	var out struct {
		Status       string `json:"status"`
		ErrorMessage string `json:"errorMessage"`
	}
	if err := g.iyzipayCall(ctx, "/payment/refund", buf, pki, &out); err != nil {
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
