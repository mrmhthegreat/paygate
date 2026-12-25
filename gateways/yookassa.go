package gateways

import (
	"bytes"
	"context"
	"crypto/rand"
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
// YooKassa (Russia)
// Http client calls with Basic auth + Idempotence-Key.
// ============================================================

// YookassaGateway implements paygate.PaymentGateway for YooKassa.
type YookassaGateway struct {
	shopID    string
	secretKey string
}

// NewYookassa constructs a YookassaGateway from the merchant's stored settings.
//
// Settings keys:
//
//	shop_id     — YooKassa shop ID
//	secret_key  — YooKassa secret key (live_ / test_)
func NewYookassa(settings map[string]string) paygate.PaymentGateway {
	g := &YookassaGateway{}
	if settings != nil {
		g.shopID = settings["shop_id"]
		g.secretKey = settings["secret_key"]
	}
	return g
}

func (g *YookassaGateway) Name() string { return "yookassa" }

// yookassaAPIBase is overridable for tests.
var yookassaAPIBase = "https://api.yookassa.ru"

// yookassaIdempotenceKey returns a random v4 UUID.
func yookassaIdempotenceKey() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return fmt.Sprintf("%x", time.Now().UnixNano())
	}
	b[6] = (b[6] & 0x0f) | 0x40 // version 4
	b[8] = (b[8] & 0x3f) | 0x80 // variant 10xx
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

// yookassaCall performs one basic-auth JSON REST call against the YooKassa
// Idempotence-Key header on writes).
func (g *YookassaGateway) yookassaCall(ctx context.Context, method, path string, body any, out any) error {
	var reader io.Reader
	if body != nil {
		buf, err := json.Marshal(body)
		if err != nil {
			return fmt.Errorf("yookassa: encode request: %w", err)
		}
		reader = bytes.NewReader(buf)
	}
	req, err := http.NewRequestWithContext(ctx, method, yookassaAPIBase+path, reader)
	if err != nil {
		return fmt.Errorf("yookassa: %w", err)
	}
	req.SetBasicAuth(g.shopID, g.secretKey)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Idempotence-Key", yookassaIdempotenceKey())
	}
	resp, err := doHTTP(req)
	if err != nil {
		return fmt.Errorf("yookassa: http: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode >= 400 {
		return fmt.Errorf("yookassa: API error %s: %s", resp.Status, truncate(string(respBody), 300))
	}
	if out != nil && len(respBody) > 0 {
		if err := json.Unmarshal(respBody, out); err != nil {
			return fmt.Errorf("yookassa: decode response: %w", err)
		}
	}
	return nil
}

// CreateCheckout creates a YooKassa payment and returns the confirmation URL.
// redirected to confirmation.confirmation_url.
func (g *YookassaGateway) CreateCheckout(ctx context.Context, order paygate.Order) (string, error) {
	if g.shopID == "" || g.secretKey == "" {
		return "", fmt.Errorf("yookassa: shop_id and secret_key required")
	}
	if order.Amount.LessThanOrEqual(decimal.Zero) {
		return "", fmt.Errorf("yookassa: amount must be positive")
	}
	if !strings.EqualFold(order.Currency, "RUB") {
		return "", fmt.Errorf("yookassa: currency is not supported")
	}
	returnURL := order.RedirectURL
	if returnURL == "" {
		returnURL = order.WebhookURL
	}

	var payload struct {
		Amount struct {
			Value    string `json:"value"`
			Currency string `json:"currency"`
		} `json:"amount"`
		Description  string `json:"description,omitempty"`
		Confirmation struct {
			Type      string `json:"type"`
			ReturnURL string `json:"return_url"`
		} `json:"confirmation"`
		Capture  bool              `json:"capture"`
		Metadata map[string]string `json:"metadata,omitempty"`
	}
	// JSON strings with two decimal places.
	payload.Amount.Value = order.Amount.StringFixed(2)
	payload.Amount.Currency = "RUB"
	payload.Description = clip(order.Description, 128)
	payload.Confirmation.Type = "redirect"
	payload.Confirmation.ReturnURL = returnURL
	payload.Capture = true
	// The order id is stored in metadata so payment notifications can map
	// back to the order row.
	payload.Metadata = map[string]string{"order_id": order.OrderID}

	var out struct {
		ID           string `json:"id"`
		Status       string `json:"status"`
		Paid         bool   `json:"paid"`
		Confirmation struct {
			Type            string `json:"type"`
			ConfirmationURL string `json:"confirmation_url"`
		} `json:"confirmation"`
	}
	if err := g.yookassaCall(ctx, http.MethodPost, "/v3/payments", &payload, &out); err != nil {
		return "", err
	}
	if out.Confirmation.ConfirmationURL == "" {
		return "", fmt.Errorf("yookassa: confirmation_url missing in response")
	}
	return out.Confirmation.ConfirmationURL, nil
}

// yookassaNotification is the webhook envelope: {type, event, object}.
type yookassaNotification struct {
	Type   string          `json:"type"`
	Event  string          `json:"event"`
	Object json.RawMessage `json:"object"`
}

// yookassaPayment is the subset of a YooKassa payment object we read.
type yookassaPayment struct {
	ID       string            `json:"id"`
	Status   string            `json:"status"`
	Paid     bool              `json:"paid"`
	Metadata map[string]string `json:"metadata"`
}

// yookassaRefund is the subset of a YooKassa refund object we read.
type yookassaRefund struct {
	ID        string            `json:"id"`
	PaymentID string            `json:"payment_id"`
	Status    string            `json:"status"`
	Metadata  map[string]string `json:"metadata"`
}

// HandleWebhook parses the YooKassa notification JSON ({type, event, object})
// and confirms it by re-fetching the object from the API — the same
// event payment.succeeded → succeeded, payment.canceled → failed,
// refund.succeeded → refunded.
func (g *YookassaGateway) HandleWebhook(ctx context.Context, payload []byte, headers http.Header) (paygate.OrderResult, error) {
	if g.shopID == "" || g.secretKey == "" {
		return paygate.OrderResult{}, fmt.Errorf("yookassa: shop_id and secret_key required for verification")
	}
	var note yookassaNotification
	if err := json.Unmarshal(payload, &note); err != nil {
		return paygate.OrderResult{}, fmt.Errorf("yookassa: invalid webhook payload: %w", err)
	}

	if strings.HasPrefix(note.Event, "refund.") {
		var refund yookassaRefund
		if err := json.Unmarshal(note.Object, &refund); err != nil {
			return paygate.OrderResult{}, fmt.Errorf("yookassa: invalid refund object: %w", err)
		}
		if refund.ID == "" {
			return paygate.OrderResult{}, fmt.Errorf("yookassa: refund id missing in notification")
		}
		confirmed, err := g.yookassaGetRefund(ctx, refund.ID)
		if err != nil {
			return paygate.OrderResult{}, err
		}
		orderID := confirmed.Metadata["order_id"]
		if orderID == "" && confirmed.PaymentID != "" {
			if p, perr := g.yookassaGetPayment(ctx, confirmed.PaymentID); perr == nil {
				orderID = p.Metadata["order_id"]
			}
		}
		if orderID == "" {
			return paygate.OrderResult{}, fmt.Errorf("yookassa: refund %s has no order id: %w", confirmed.ID, paygate.ErrIgnored)
		}
		status := paygate.StatusPending
		if note.Event == "refund.succeeded" && confirmed.Status == "succeeded" {
			status = paygate.StatusRefunded
		}
		return paygate.OrderResult{
			OrderID:       orderID,
			PaymentStatus: status,
			TransactionID: confirmed.ID,
			RawResponse:   payload,
		}, nil
	}

	var pmt yookassaPayment
	if err := json.Unmarshal(note.Object, &pmt); err != nil {
		return paygate.OrderResult{}, fmt.Errorf("yookassa: invalid payment object: %w", err)
	}
	if pmt.ID == "" {
		return paygate.OrderResult{}, fmt.Errorf("yookassa: payment id missing in notification")
	}
	confirmed, err := g.yookassaGetPayment(ctx, pmt.ID)
	if err != nil {
		return paygate.OrderResult{}, err
	}
	status := paygate.StatusPending
	switch confirmed.Status {
	case "succeeded":
		status = paygate.StatusSucceeded
	case "canceled":
		status = paygate.StatusFailed
	}
	// Only the fetched object counts; the notification is not signed.
	orderID := confirmed.Metadata["order_id"]
	if orderID == "" {
		return paygate.OrderResult{}, fmt.Errorf("yookassa: payment %s has no order id: %w", confirmed.ID, paygate.ErrIgnored)
	}
	return paygate.OrderResult{
		OrderID:       orderID,
		PaymentStatus: status,
		TransactionID: confirmed.ID,
		RawResponse:   payload,
	}, nil
}

func (g *YookassaGateway) yookassaGetPayment(ctx context.Context, paymentID string) (*yookassaPayment, error) {
	var p yookassaPayment
	if err := g.yookassaCall(ctx, http.MethodGet, "/v3/payments/"+url.PathEscape(paymentID), nil, &p); err != nil {
		return nil, err
	}
	return &p, nil
}

// yookassaGetRefund re-fetches a refund via GET /v3/refunds/{id}.
func (g *YookassaGateway) yookassaGetRefund(ctx context.Context, refundID string) (*yookassaRefund, error) {
	var r yookassaRefund
	if err := g.yookassaCall(ctx, http.MethodGet, "/v3/refunds/"+url.PathEscape(refundID), nil, &r); err != nil {
		return nil, err
	}
	return &r, nil
}

// Refund issues a refund: POST /v3/refunds {payment_id, amount, description}. A
// zero amount refunds order.Amount.
func (g *YookassaGateway) Refund(ctx context.Context, order paygate.Order, amount decimal.Decimal) error {
	if g.shopID == "" || g.secretKey == "" {
		return fmt.Errorf("yookassa: shop_id and secret_key required")
	}
	paymentID := order.TransactionID
	if paymentID == "" {
		return fmt.Errorf("yookassa: no payment id known for order %s", order.OrderID)
	}
	refundAmount := amount
	if !refundAmount.GreaterThan(decimal.Zero) {
		// Full refund of the original charge amount.
		refundAmount = order.Amount
	}
	currency := order.Currency
	if currency == "" {
		currency = "RUB"
	}
	var payload struct {
		PaymentID string `json:"payment_id"`
		Amount    struct {
			Value    string `json:"value"`
			Currency string `json:"currency"`
		} `json:"amount"`
		Description string            `json:"description,omitempty"`
		Metadata    map[string]string `json:"metadata,omitempty"`
	}
	payload.PaymentID = paymentID
	payload.Amount.Value = refundAmount.StringFixed(2)
	payload.Amount.Currency = currency
	payload.Description = "Refund for order " + order.OrderID
	payload.Metadata = map[string]string{"order_id": order.OrderID}

	var out yookassaRefund
	if err := g.yookassaCall(ctx, http.MethodPost, "/v3/refunds", &payload, &out); err != nil {
		return err
	}
	if out.Status == "canceled" {
		return fmt.Errorf("yookassa: refund canceled")
	}
	return nil
}

func init() {
	paygate.DefaultRegistry().Register(NewYookassa(nil))
	paygate.RegisterFactory("yookassa", NewYookassa)
}
