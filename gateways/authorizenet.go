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
	"net/url"
	"strings"

	"github.com/shopspring/decimal"

	"github.com/paygate-go/paygate"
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
//	enabled         — "1" / "0"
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

// authorizenetTransactionRequest is the transactionRequest body shared by the
// hosted-payment-page and refundTransaction requests.
type authorizenetTransactionRequest struct {
	TransactionType string                `json:"transactionType"`
	Amount          string                `json:"amount"`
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
	resp, err := sharedHTTPClient.Do(req)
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
// getHostedPaymentPageRequest and redirect the customer to
// https://(test|accept).authorize.net/payment/payment?id={token}.
func (g *AuthorizenetGateway) CreateCheckout(ctx context.Context, order paygate.Order) (string, error) {
	if g.apiLoginID == "" || g.transactionKey == "" {
		return "", fmt.Errorf("authorizenet: api_login_id and transaction_key required")
	}
	if order.Amount.LessThanOrEqual(decimal.Zero) {
		return "", fmt.Errorf("authorizenet: amount must be positive")
	}
	returnURL := order.WebhookURL
	if returnURL == "" {
		returnURL = order.RedirectURL
	}

	tr := authorizenetTransactionRequest{
		TransactionType: "authCaptureTransaction",
		Amount:          order.Amount.StringFixed(2),
		Order:           &authorizenetOrder{InvoiceNumber: order.OrderID, Description: order.Description},
	}
	if order.CustomerEmail != "" {
		tr.Customer = &authorizenetCustomer{Email: order.CustomerEmail}
	}
	// hostedPaymentReturnOptions is a JSON-encoded setting value pointing the
	// hosted page back at our webhook/callback route.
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
	reqBody.GetHostedPaymentPageRequest.RefID = truncate(order.OrderID, 20) // refId max 20 chars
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
	return checkoutURL + "?id=" + url.QueryEscape(out.Token), nil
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
// paygate.captureCreated/authcaptureCreated → succeeded,
// paygate.refundCreated → refunded, paygate.voided/declined → failed.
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
	if !hmac.Equal([]byte(expected), []byte(sig)) {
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
		return paygate.OrderResult{}, fmt.Errorf("authorizenet: invoice number missing in notification")
	}

	status := paygate.StatusPending
	event := notif.EventType
	switch {
	case strings.Contains(event, "refund"):
		status = paygate.StatusRefunded
	case strings.Contains(event, "void"), strings.Contains(event, "declined"):
		status = paygate.StatusFailed
	case strings.Contains(event, "capture"):
		// paygate.captureCreated / net.authorize.paygate.authcapture.created.
		status = paygate.StatusSucceeded
	}

	return paygate.OrderResult{
		OrderID:       orderID,
		PaymentStatus: status,
		TransactionID: notif.Payload.ID,
		RawResponse:   payload,
	}, nil
}

// Refund issues a refundTransaction against the original charge.
//
// POST createTransactionRequest with transactionType "refundTransaction",
// amount and refTransId = the original transaction id (order.TransactionID).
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
		RefTransID:      transID,
	}

	var out struct {
		TransactionResponse struct {
			ResponseCode string `json:"responseCode"`
			TransID      string `json:"transId"`
		} `json:"transactionResponse"`
	}
	return g.authorizenetCall(ctx, reqBody, &out)
}

func init() {
	paygate.DefaultRegistry().Register(NewAuthorizenet(nil))
	paygate.RegisterFactory("authorizenet", NewAuthorizenet)
}
