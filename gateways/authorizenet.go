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
	"strings"

	"github.com/shopspring/decimal"

	"github.com/mrmhthegreat/paygate"
)

// ============================================================
// Authorize.Net
// this adapter is redirect-based, so it uses the Accept Hosted Payment Page
// API instead, plus the net.authorize webhook notifications for status.
// ============================================================

// AuthorizenetGateway implements paygate.PaymentGateway for Authorize.Net.
type AuthorizenetGateway struct {
	apiLoginID     string
	transactionKey string
	mode           string // "sandbox" or "live"
	signatureKey   string // for webhook verification
}

// NewAuthorizenet constructs an AuthorizenetGateway from the merchant's stored settings.
//
// Settings keys:
//
//	api_login_id    — Authorize.Net API login ID
//	transaction_key — Authorize.Net transaction key
//	signature_key   — Authorize.Net signature key (webhooks)
//	mode            — "sandbox" or "live"
func NewAuthorizenet(settings map[string]string) paygate.PaymentGateway {
	g := &AuthorizenetGateway{mode: "sandbox"}
	if settings != nil {
		g.apiLoginID = settings["api_login_id"]
		g.transactionKey = settings["transaction_key"]
		g.signatureKey = settings["signature_key"]
		if m := settings["mode"]; m != "" {
			g.mode = m
		}
	}
	return g
}

func (g *AuthorizenetGateway) Name() string { return "authorizenet" }

// Authorize.Net hosts per mode, overridable for tests.
// sandbox → apitest.authorize.net (both serve /xml/v1/request.api).
var (
	authorizenetSandboxAPIBase     = "https://apitest.authorize.net"
	authorizenetLiveAPIBase        = "https://api.authorize.net"
	authorizenetSandboxCheckoutURL = "https://test.authorize.net/payment/payment"
	authorizenetLiveCheckoutURL    = "https://accept.authorize.net/payment/payment"
)

// authorizenetAPIBase returns the API host for the configured mode.
func (g *AuthorizenetGateway) authorizenetAPIBase() string {
	if g.mode == "live" {
		return authorizenetLiveAPIBase
	}
	return authorizenetSandboxAPIBase
}

// authorizenetAuth is the merchantAuthentication block shared by every
// Authorize.Net request.
type authorizenetAuth struct {
	Name           string `json:"name"`
	TransactionKey string `json:"transactionKey"`
}

// authorizenetOrder is the order block (invoiceNumber carries our order id).
type authorizenetOrder struct {
	InvoiceNumber string `json:"invoiceNumber,omitempty"`
	Description   string `json:"description,omitempty"`
}

// authorizenetCustomer is the customer block of transactionRequest.
type authorizenetCustomer struct {
	Email string `json:"email,omitempty"`
}

// authorizenetPayment identifies the card a refund goes back to.
type authorizenetPayment struct {
	CreditCard struct {
		CardNumber     string `json:"cardNumber"`
		ExpirationDate string `json:"expirationDate"`
	} `json:"creditCard"`
}

// authorizenetTransactionRequest is the transactionRequest body shared by the
// hosted-payment-page and refundTransaction requests.
type authorizenetTransactionRequest struct {
	TransactionType string                `json:"transactionType"`
	Amount          string                `json:"amount"`
	Payment         *authorizenetPayment  `json:"payment,omitempty"`
	RefTransID      string                `json:"refTransId,omitempty"`
	Order           *authorizenetOrder    `json:"order,omitempty"`
	Customer        *authorizenetCustomer `json:"customer,omitempty"`
}

// authorizenetSetting is one hostedPaymentSettings entry; settingValue is a
// JSON-encoded string per the Accept Hosted docs.
type authorizenetSetting struct {
	SettingName  string `json:"settingName"`
	SettingValue string `json:"settingValue"`
}

// authorizenetCall posts one JSON request to /xml/v1/request.api and decodes
// (preg_replace('/^\x{FEFF}/u', ”)) is stripped and
// messages.resultCode == "Error" is turned into an error.
func (g *AuthorizenetGateway) authorizenetCall(ctx context.Context, request any, out any) error {
	body, err := json.Marshal(request)
	if err != nil {
		return fmt.Errorf("authorizenet: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost,
		g.authorizenetAPIBase()+"/xml/v1/request.api", bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("authorizenet: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	resp, err := doHTTP(req)
	if err != nil {
		return fmt.Errorf("authorizenet: http: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode >= 400 {
		return fmt.Errorf("authorizenet: API returned %s: %s", resp.Status, truncate(string(respBody), 300))
	}
	respBody = bytes.TrimPrefix(respBody, []byte("\xEF\xBB\xBF"))

	var envelope struct {
		Messages struct {
			ResultCode string `json:"resultCode"`
			Message    []struct {
				Code string `json:"code"`
				Text string `json:"text"`
			} `json:"message"`
		} `json:"messages"`
	}
	if err := json.Unmarshal(respBody, &envelope); err != nil {
		return fmt.Errorf("authorizenet: decode response: %w", err)
	}
	if envelope.Messages.ResultCode == "Error" {
		text := "Unknown API error."
		if len(envelope.Messages.Message) > 0 && envelope.Messages.Message[0].Text != "" {
			text = envelope.Messages.Message[0].Text
		}
		return fmt.Errorf("authorizenet: AuthorizeNet API Error: %s", text)
	}
	if out != nil && len(respBody) > 0 {
		if err := json.Unmarshal(respBody, out); err != nil {
			return fmt.Errorf("authorizenet: decode response: %w", err)
		}
	}
	return nil
}

// CreateCheckout requests a hosted-payment-page token and returns the Accept
// Hosted Payment URL.
//
// createTransactionRequest/authCaptureTransaction); the Go interface is
// redirect-based, so we use the same transactionRequest inside a
// getHostedPaymentPageRequest and POST the customer's browser to
// https://(test|accept).authorize.net/payment/payment with the token.
func (g *AuthorizenetGateway) CreateCheckout(ctx context.Context, order paygate.Order) (string, error) {
	if g.apiLoginID == "" || g.transactionKey == "" {
		return "", fmt.Errorf("authorizenet: api_login_id and transaction_key required")
	}
	if order.Amount.LessThanOrEqual(decimal.Zero) {
		return "", fmt.Errorf("authorizenet: amount must be positive")
	}
	if len(order.OrderID) > 20 {
		// It travels as the invoice number, which is how webhooks find the order.
		return "", fmt.Errorf("authorizenet: order id longer than 20 characters")
	}
	returnURL := firstNonEmpty(order.RedirectURL, order.WebhookURL)

	tr := authorizenetTransactionRequest{
		TransactionType: "authCaptureTransaction",
		Amount:          order.Amount.StringFixed(2),
		Order:           &authorizenetOrder{InvoiceNumber: order.OrderID, Description: clip(order.Description, 255)},
	}
	if order.CustomerEmail != "" {
		tr.Customer = &authorizenetCustomer{Email: order.CustomerEmail}
	}
	// hostedPaymentReturnOptions is a JSON-encoded setting value pointing the
	// customer back to the shop.
	returnOpts, _ := json.Marshal(map[string]any{
		"showReceipt":   false,
		"url":           returnURL,
		"urlText":       "Continue",
		"cancelUrl":     returnURL,
		"cancelUrlText": "Cancel",
	})

	reqBody := struct {
		GetHostedPaymentPageRequest struct {
			MerchantAuthentication authorizenetAuth               `json:"merchantAuthentication"`
			RefID                  string                         `json:"refId,omitempty"`
			TransactionRequest     authorizenetTransactionRequest `json:"transactionRequest"`
			HostedPaymentSettings  struct {
				Setting []authorizenetSetting `json:"setting"`
			} `json:"hostedPaymentSettings"`
		} `json:"getHostedPaymentPageRequest"`
	}{}
	reqBody.GetHostedPaymentPageRequest.MerchantAuthentication =
		authorizenetAuth{Name: g.apiLoginID, TransactionKey: g.transactionKey}
	reqBody.GetHostedPaymentPageRequest.RefID = order.OrderID
	reqBody.GetHostedPaymentPageRequest.TransactionRequest = tr
	reqBody.GetHostedPaymentPageRequest.HostedPaymentSettings.Setting = []authorizenetSetting{
		{SettingName: "hostedPaymentReturnOptions", SettingValue: string(returnOpts)},
	}

	var out struct {
		Token string `json:"token"`
	}
	if err := g.authorizenetCall(ctx, reqBody, &out); err != nil {
		return "", err
	}
	if out.Token == "" {
		return "", fmt.Errorf("authorizenet: token missing in response")
	}
	checkoutURL := authorizenetSandboxCheckoutURL
	if g.mode == "live" {
		checkoutURL = authorizenetLiveCheckoutURL
	}
	// The page takes the token as a form POST only.
	return postForm(checkoutURL, []formField{{"token", out.Token}}), nil
}

// authorizenetNotification is the subset of the net.authorize webhook
// notification we read: {notificationId, eventType, payload}.
type authorizenetNotification struct {
	NotificationID string `json:"notificationId"`
	EventType      string `json:"eventType"`
	Payload        struct {
		EntityName    string `json:"entityName"`
		ID            string `json:"id"`
		InvoiceNumber string `json:"invoiceNumber"`
		Order         struct {
			InvoiceNumber string `json:"invoiceNumber"`
		} `json:"order"`
	} `json:"payload"`
}

// HandleWebhook verifies the X-ANET-Signature header (HMAC-SHA512 of the raw
// body with the signature key, hex, prefixed "sha512=") and normalizes the
// mapping follows the Authorize.Net notification docs:
// payment.authcapture.created, payment.priorAuthCapture.created → succeeded,
// payment.refund.created → refunded, payment.void.created, fraud.declined → failed.
func (g *AuthorizenetGateway) HandleWebhook(ctx context.Context, payload []byte, headers http.Header) (paygate.OrderResult, error) {
	if g.signatureKey == "" {
		return paygate.OrderResult{}, fmt.Errorf("authorizenet: signature_key not configured")
	}
	sig := headers.Get("X-ANET-Signature")
	if sig == "" {
		return paygate.OrderResult{}, fmt.Errorf("authorizenet: missing X-ANET-Signature header")
	}
	sig = strings.TrimPrefix(sig, "sha512=")
	mac := hmac.New(sha512.New, []byte(g.signatureKey))
	mac.Write(payload)
	expected := hex.EncodeToString(mac.Sum(nil))
	if !hmac.Equal([]byte(expected), []byte(strings.ToLower(sig))) { // sent in upper case
		return paygate.OrderResult{}, fmt.Errorf("authorizenet: webhook signature mismatch")
	}

	var notif authorizenetNotification
	if err := json.Unmarshal(payload, &notif); err != nil {
		return paygate.OrderResult{}, fmt.Errorf("authorizenet: invalid notification payload: %w", err)
	}
	orderID := notif.Payload.InvoiceNumber
	if orderID == "" {
		orderID = notif.Payload.Order.InvoiceNumber
	}
	if orderID == "" {
		return paygate.OrderResult{}, fmt.Errorf("authorizenet: %s has no invoice number: %w", notif.EventType, paygate.ErrIgnored)
	}

	status := paygate.StatusPending
	event := notif.EventType
	switch {
	case strings.Contains(event, "refund"):
		status = paygate.StatusRefunded
	case strings.Contains(event, "void"), strings.Contains(event, "declined"):
		status = paygate.StatusFailed
	case strings.Contains(strings.ToLower(event), "capture"):
		status = paygate.StatusSucceeded
	}

	return paygate.OrderResult{
		OrderID:       orderID,
		PaymentStatus: status,
		TransactionID: notif.Payload.ID,
		RawResponse:   payload,
	}, nil
}

// authorizenetCardLast4 looks up the last four card digits of a transaction,
// which refundTransaction requires.
func (g *AuthorizenetGateway) authorizenetCardLast4(ctx context.Context, transID string) (string, error) {
	reqBody := struct {
		Request struct {
			MerchantAuthentication authorizenetAuth `json:"merchantAuthentication"`
			TransID                string           `json:"transId"`
		} `json:"getTransactionDetailsRequest"`
	}{}
	reqBody.Request.MerchantAuthentication = authorizenetAuth{Name: g.apiLoginID, TransactionKey: g.transactionKey}
	reqBody.Request.TransID = transID
	var out struct {
		Transaction struct {
			Payment struct {
				CreditCard struct {
					CardNumber string `json:"cardNumber"` // "XXXX1111"
				} `json:"creditCard"`
			} `json:"payment"`
		} `json:"transaction"`
	}
	if err := g.authorizenetCall(ctx, reqBody, &out); err != nil {
		return "", err
	}
	card := out.Transaction.Payment.CreditCard.CardNumber
	if len(card) < 4 {
		return "", fmt.Errorf("authorizenet: transaction %s was not paid by card", transID)
	}
	return card[len(card)-4:], nil
}

// Refund issues a refundTransaction against the original charge. A zero
// amount refunds order.Amount. Authorize.Net only refunds settled
// transactions; settlement runs once a day.
func (g *AuthorizenetGateway) Refund(ctx context.Context, order paygate.Order, amount decimal.Decimal) error {
	if g.apiLoginID == "" || g.transactionKey == "" {
		return fmt.Errorf("authorizenet: api_login_id and transaction_key required")
	}
	transID := order.TransactionID
	if transID == "" {
		return fmt.Errorf("authorizenet: transaction id required for refund")
	}
	if amount.LessThanOrEqual(decimal.Zero) {
		amount = order.Amount // full refund
	}
	if amount.LessThanOrEqual(decimal.Zero) {
		return fmt.Errorf("authorizenet: refund amount must be positive")
	}
	last4, err := g.authorizenetCardLast4(ctx, transID)
	if err != nil {
		return err
	}
	payment := &authorizenetPayment{}
	payment.CreditCard.CardNumber = last4
	payment.CreditCard.ExpirationDate = "XXXX"

	reqBody := struct {
		CreateTransactionRequest struct {
			MerchantAuthentication authorizenetAuth               `json:"merchantAuthentication"`
			TransactionRequest     authorizenetTransactionRequest `json:"transactionRequest"`
		} `json:"createTransactionRequest"`
	}{}
	reqBody.CreateTransactionRequest.MerchantAuthentication =
		authorizenetAuth{Name: g.apiLoginID, TransactionKey: g.transactionKey}
	reqBody.CreateTransactionRequest.TransactionRequest = authorizenetTransactionRequest{
		TransactionType: "refundTransaction",
		Amount:          amount.StringFixed(2),
		Payment:         payment,
		RefTransID:      transID,
	}

	var out struct {
		TransactionResponse struct {
			ResponseCode string `json:"responseCode"`
			Errors       []struct {
				ErrorText string `json:"errorText"`
			} `json:"errors"`
		} `json:"transactionResponse"`
	}
	if err := g.authorizenetCall(ctx, reqBody, &out); err != nil {
		return err
	}
	// The envelope can say Ok while the transaction itself was refused.
	if tr := out.TransactionResponse; tr.ResponseCode != "1" {
		msg := "response code " + tr.ResponseCode
		if len(tr.Errors) > 0 {
			msg = tr.Errors[0].ErrorText
		}
		return fmt.Errorf("authorizenet: refund refused: %s", msg)
	}
	return nil
}

func init() {
	paygate.DefaultRegistry().Register(NewAuthorizenet(nil))
	paygate.RegisterFactory("authorizenet", NewAuthorizenet)
}
