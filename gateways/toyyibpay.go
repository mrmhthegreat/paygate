package gateways

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/shopspring/decimal"

	"github.com/mrmhthegreat/paygate"
)

// ============================================================
// Toyyibpay (Malaysia)
// ============================================================

// ToyyibpayGateway implements paygate.PaymentGateway for Toyyibpay.
type ToyyibpayGateway struct {
	userSecret       string
	categoryCode     string
	mode             string // "sandbox" or "live"
	paymentChannel   string // "0" FPX, "1" card, "2" both
	chargeToCustomer string // "0" / "1" — who bears the Toyyibpay fee
}

// NewToyyibpay constructs a ToyyibpayGateway from the merchant's stored settings.
//
// Settings keys:
//
//	user_secret        — Toyyibpay user secret key
//	category_code      — Toyyibpay category code
//	mode               — "sandbox" or "live"
//	payment_channel    — billPaymentChannel ("0" FPX, "1" card, "2" both; default "2")
//	charge_to_customer — billChargeToCustomer ("0"/"1", default "1")
func NewToyyibpay(settings map[string]string) paygate.PaymentGateway {
	g := &ToyyibpayGateway{mode: "sandbox", paymentChannel: "2", chargeToCustomer: "1"}
	if settings != nil {
		g.userSecret = settings["user_secret"]
		g.categoryCode = settings["category_code"]
		if m := settings["mode"]; m != "" {
			g.mode = m
		}
		if m := settings["payment_channel"]; m != "" {
			g.paymentChannel = m
		}
		if m := settings["charge_to_customer"]; m != "" {
			g.chargeToCustomer = m
		}
	}
	return g
}

func (g *ToyyibpayGateway) Name() string { return "toyyibpay" }

// Overridable for tests.
var (
	toyyibpayLiveBase    = "https://toyyibpay.com"
	toyyibpaySandboxBase = "https://dev.toyyibpay.com"
)

// toyyibpayBase mirrors ToyyibpayService's baseUrl selection: mode "live" →
// toyyibpay.com, anything else → dev.toyyibpay.com.
func (g *ToyyibpayGateway) toyyibpayBase() string {
	if g.mode == "live" {
		return toyyibpayLiveBase
	}
	return toyyibpaySandboxBase
}

// toyyibpayCall performs one form-encoded POST to the Toyyibpay API
func (g *ToyyibpayGateway) toyyibpayCall(ctx context.Context, path string, form url.Values, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, g.toyyibpayBase()+path,
		strings.NewReader(form.Encode()))
	if err != nil {
		return fmt.Errorf("toyyibpay: %w", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := doHTTP(req)
	if err != nil {
		return fmt.Errorf("toyyibpay: http: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode >= 400 {
		msg := string(respBody)
		var errBody struct {
			Message string `json:"message"`
			Error   string `json:"error"`
		}
		if json.Unmarshal(respBody, &errBody) == nil {
			if errBody.Message != "" {
				msg = errBody.Message
			} else if errBody.Error != "" {
				msg = errBody.Error
			}
		}
		return fmt.Errorf("toyyibpay: API returned %s: %s", resp.Status, truncate(msg, 300))
	}
	if out != nil && len(respBody) > 0 {
		if err := json.Unmarshal(respBody, out); err != nil {
			return fmt.Errorf("toyyibpay: decode response: %w", err)
		}
	}
	return nil
}

// toyyibpaySanitize keeps only the characters bill names allow (letters,
// digits, space, underscore), up to max.
func toyyibpaySanitize(s string, max int, fallback string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9',
			r == ' ', r == '_':
			b.WriteRune(r)
		}
	}
	out := strings.TrimSpace(b.String())
	if len(out) > max {
		out = strings.TrimSpace(out[:max])
	}
	if out == "" {
		return fallback
	}
	return out
}

// toyyibpaySen converts an amount into Toyyibpay's billAmount (sen, 1/100 MYR).
func toyyibpaySen(amount decimal.Decimal) string {
	return amount.Shift(2).Round(0).String()
}

// CreateCheckout creates a Toyyibpay bill and returns the payment URL.
// the response's [0].BillCode builds the payment URL {base}/{BillCode}.
func (g *ToyyibpayGateway) CreateCheckout(ctx context.Context, order paygate.Order) (string, error) {
	if g.userSecret == "" || g.categoryCode == "" {
		return "", fmt.Errorf("toyyibpay: user_secret and category_code required")
	}
	if order.Currency != "" && !strings.EqualFold(order.Currency, "MYR") {
		return "", fmt.Errorf("toyyibpay: only MYR is supported, not %s", order.Currency)
	}
	if order.Amount.LessThanOrEqual(decimal.Zero) {
		return "", fmt.Errorf("toyyibpay: amount must be positive")
	}
	if order.CustomerPhone == "" || order.CustomerEmail == "" {
		return "", fmt.Errorf("toyyibpay: customer email and phone required")
	}
	returnURL := order.RedirectURL
	if returnURL == "" {
		returnURL = order.WebhookURL
	}
	callbackURL := order.WebhookURL
	if callbackURL == "" {
		callbackURL = order.RedirectURL
	}

	form := url.Values{}
	form.Set("userSecretKey", g.userSecret)
	form.Set("categoryCode", g.categoryCode)
	form.Set("billName", toyyibpaySanitize(order.Description, 30, "Payment"))
	form.Set("billDescription", toyyibpaySanitize(order.Description, 100, "Payment Description"))
	form.Set("billReturnUrl", returnURL)
	form.Set("billCallbackUrl", callbackURL)
	form.Set("billTo", order.CustomerName)
	form.Set("billEmail", order.CustomerEmail)
	form.Set("billPhone", order.CustomerPhone)
	form.Set("billExternalReferenceNo", order.OrderID)
	form.Set("billAmount", toyyibpaySen(order.Amount))
	form.Set("billPriceSetting", "1")
	form.Set("billPayorInfo", "1")
	form.Set("billPaymentChannel", g.paymentChannel)
	form.Set("billChargeToCustomer", g.chargeToCustomer)
	form.Set("billExpiryDays", "7")
	form.Set("billExpiryDate", time.Now().AddDate(0, 0, 7).Format("02-01-2006"))
	form.Set("billContentEmail", "Thank you for your payment!")

	var raw json.RawMessage
	if err := g.toyyibpayCall(ctx, "/index.php/api/createBill", form, &raw); err != nil {
		return "", err
	}
	billCode, apiErr := toyyibpayBillCode(raw)
	if billCode == "" {
		if apiErr != "" {
			return "", fmt.Errorf("toyyibpay: %s", apiErr)
		}
		return "", fmt.Errorf("toyyibpay: invalid response from Toyyibpay API: BillCode not found")
	}
	return g.toyyibpayBase() + "/" + billCode, nil
}

// toyyibpayBillCode extracts the BillCode from a createBill response:
// normally a JSON array [{BillCode: "..."}];
// a {status: "error", msg} object is an API error, and some sandbox responses
// return the bill code inline as a bare JSON string.
func toyyibpayBillCode(raw json.RawMessage) (code, apiErr string) {
	var errObj struct {
		Status string `json:"status"`
		Msg    string `json:"msg"`
	}
	if json.Unmarshal(raw, &errObj) == nil && errObj.Status == "error" {
		if errObj.Msg == "" {
			errObj.Msg = "invalid response from Toyyibpay API"
		}
		return "", errObj.Msg
	}
	var bills []struct {
		BillCode string `json:"BillCode"`
		Status   string `json:"status"`
		Msg      string `json:"msg"`
	}
	if err := json.Unmarshal(raw, &bills); err == nil && len(bills) > 0 {
		if bills[0].Status == "error" {
			return "", bills[0].Msg
		}
		return bills[0].BillCode, ""
	}
	var inline string
	if err := json.Unmarshal(raw, &inline); err == nil {
		return inline, ""
	}
	return "", ""
}

// toyyibpayTransaction is one entry of getBillTransactions' response.
type toyyibpayTransaction struct {
	BillPaymentStatus       flexString `json:"billpaymentStatus"`
	BillExternalReferenceNo string     `json:"billExternalReferenceNo"`
}

// HandleWebhook parses the Toyyibpay callback (the form POST Toyyibpay sends
// to billCallbackUrl), using only its bill code: status and order id are read
// back with getBillTransactions.
func (g *ToyyibpayGateway) HandleWebhook(ctx context.Context, payload []byte, headers http.Header) (paygate.OrderResult, error) {
	if g.userSecret == "" {
		return paygate.OrderResult{}, fmt.Errorf("toyyibpay: user_secret required")
	}
	form, err := url.ParseQuery(strings.TrimSpace(string(payload)))
	if err != nil {
		return paygate.OrderResult{}, fmt.Errorf("toyyibpay: invalid callback payload: %w", err)
	}
	billCode := form.Get("billcode")
	if billCode == "" {
		billCode = form.Get("billCode")
	}
	if billCode == "" {
		return paygate.OrderResult{}, fmt.Errorf("toyyibpay: the bill code is required")
	}

	verify := url.Values{}
	verify.Set("userSecretKey", g.userSecret)
	verify.Set("billCode", billCode)
	var raw json.RawMessage
	if err := g.toyyibpayCall(ctx, "/index.php/api/getBillTransactions", verify, &raw); err != nil {
		return paygate.OrderResult{}, err
	}
	var txns []toyyibpayTransaction
	if err := json.Unmarshal(raw, &txns); err != nil || len(txns) == 0 {
		var single toyyibpayTransaction
		if json.Unmarshal(raw, &single) == nil && single.BillPaymentStatus != "" {
			txns = append(txns, single)
		}
	}
	if len(txns) == 0 {
		return paygate.OrderResult{}, fmt.Errorf("toyyibpay: no transactions found for bill %s", billCode)
	}
	// A bill lists every attempt. 1 = paid, 2 and 4 = pending, 3 = failed.
	status := paygate.StatusFailed
	orderID := ""
	for _, txn := range txns {
		orderID = firstNonEmpty(orderID, txn.BillExternalReferenceNo)
		switch txn.BillPaymentStatus {
		case "1":
			status = paygate.StatusSucceeded
		case "2", "4":
			if status == paygate.StatusFailed {
				status = paygate.StatusPending
			}
		}
	}
	if orderID == "" {
		return paygate.OrderResult{}, fmt.Errorf("toyyibpay: bill %s has no order id: %w", billCode, paygate.ErrIgnored)
	}
	return paygate.OrderResult{
		OrderID:       orderID,
		PaymentStatus: status,
		TransactionID: billCode,
		RawResponse:   payload,
	}, nil
}

// Refund — Toyyibpay exposes no refund API (refunds are processed from the
func (g *ToyyibpayGateway) Refund(ctx context.Context, order paygate.Order, amount decimal.Decimal) error {
	return refundUnsupported("toyyibpay")
}

func init() {
	paygate.DefaultRegistry().Register(NewToyyibpay(nil))
	paygate.RegisterFactory("toyyibpay", NewToyyibpay)
}
