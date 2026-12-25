package gateways

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	"github.com/shopspring/decimal"

	"github.com/mrmhthegreat/paygate"
)

// --- Stripe signature -------------------------------------------------

func TestVerifyStripeSignature(t *testing.T) {
	secret := "whsec_test123"
	payload := []byte(`{"id":"evt_1","type":"checkout.session.completed"}`)
	timestamp := strconv.FormatInt(time.Now().Unix(), 10)
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(timestamp))
	mac.Write([]byte("."))
	mac.Write(payload)
	sig := hex.EncodeToString(mac.Sum(nil))

	header := "t=" + timestamp + ",v1=" + sig
	if err := verifyStripeSignature(payload, header, secret); err != nil {
		t.Fatalf("valid signature rejected: %v", err)
	}
	if err := verifyStripeSignature(payload, header, "whsec_other"); err == nil {
		t.Fatal("wrong secret accepted")
	}
	if err := verifyStripeSignature([]byte("tampered"), header, secret); err == nil {
		t.Fatal("tampered payload accepted")
	}
	if err := verifyStripeSignature(payload, "v1="+sig, secret); err == nil {
		t.Fatal("missing timestamp accepted")
	}
}

// --- Stripe amounts ----------------------------------------------------

func TestStripeAmount(t *testing.T) {
	// USD (2-decimal): 12.34 → 1234 cents.
	got := stripeAmount(decimal.RequireFromString("12.34"), "USD")
	if got != 1234 {
		t.Fatalf("USD: got %d want 1234", got)
	}
	// JPY (0-decimal): 1000 → 1000.
	got = stripeAmount(decimal.RequireFromString("1000"), "JPY")
	if got != 1000 {
		t.Fatalf("JPY: got %d want 1000", got)
	}
	// Rounding: 0.005 → 1 cent.
	got = stripeAmount(decimal.RequireFromString("0.005"), "USD")
	if got != 1 {
		t.Fatalf("rounding: got %d want 1", got)
	}
}

// --- Stripe checkout + webhook against a fake API ------------------------

func TestStripeCreateCheckout(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/checkout/sessions" {
			http.NotFound(w, r)
			return
		}
		if r.Header.Get("Authorization") != "Bearer sk_test_x" {
			w.WriteHeader(401)
			return
		}
		_ = r.ParseForm()
		if r.Form.Get("client_reference_id") != "ORD-1" {
			t.Errorf("client_reference_id = %q", r.Form.Get("client_reference_id"))
		}
		if r.Form.Get("line_items[0][price_data][unit_amount]") != "1234" {
			t.Errorf("unit_amount = %q", r.Form.Get("line_items[0][price_data][unit_amount]"))
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id": "cs_test_1", "url": "https://checkout.stripe.com/c/pay/cs_test_1",
		})
	}))
	defer srv.Close()
	stripeAPIBase = srv.URL
	defer func() { stripeAPIBase = "https://api.stripe.com" }()

	g := NewStripe(map[string]string{"secret_key": "sk_test_x"})
	url, err := g.CreateCheckout(context.Background(), paygate.Order{
		OrderID: "ORD-1", Amount: decimal.RequireFromString("12.34"),
		Currency: "USD", Description: "Basic Package",
		RedirectURL: "https://app.example/success",
	})
	if err != nil {
		t.Fatalf("CreateCheckout: %v", err)
	}
	if url != "https://checkout.stripe.com/c/pay/cs_test_1" {
		t.Fatalf("url = %q", url)
	}

	// Missing key must fail.
	if _, err := NewStripe(nil).CreateCheckout(context.Background(), paygate.Order{OrderID: "x", Amount: decimal.NewFromInt(1), Currency: "USD"}); err == nil {
		t.Fatal("missing secret_key accepted")
	}
}

func TestStripeWebhook(t *testing.T) {
	secret := "whsec_test123"
	obj := map[string]any{
		"client_reference_id": "ORD-42",
		"payment_intent":      "pi_123",
	}
	payload, _ := json.Marshal(map[string]any{
		"id":   "evt_1",
		"type": "checkout.session.completed",
		"data": map[string]any{"object": obj},
	})
	timestamp := strconv.FormatInt(time.Now().Unix(), 10)
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(timestamp))
	mac.Write([]byte("."))
	mac.Write(payload)
	sig := hex.EncodeToString(mac.Sum(nil))

	g := NewStripe(map[string]string{"webhook_secret": secret}).(*StripeGateway)
	h := http.Header{}
	h.Set("Stripe-Signature", "t="+timestamp+",v1="+sig)

	res, err := g.HandleWebhook(context.Background(), payload, h)
	if err != nil {
		t.Fatalf("HandleWebhook: %v", err)
	}
	if res.OrderID != "ORD-42" || res.PaymentStatus != paygate.StatusSucceeded || res.TransactionID != "pi_123" {
		t.Fatalf("result = %+v", res)
	}

	// Refund event.
	payload2, _ := json.Marshal(map[string]any{
		"id":   "evt_2",
		"type": "charge.refunded",
		"data": map[string]any{"object": map[string]any{"payment_intent": "pi_123"}},
	})
	mac2 := hmac.New(sha256.New, []byte(secret))
	mac2.Write([]byte(timestamp))
	mac2.Write([]byte("."))
	mac2.Write(payload2)
	h.Set("Stripe-Signature", "t="+timestamp+",v1="+hex.EncodeToString(mac2.Sum(nil)))
	res2, err := g.HandleWebhook(context.Background(), payload2, h)
	if err != nil {
		t.Fatalf("HandleWebhook refund: %v", err)
	}
	if res2.PaymentStatus != paygate.StatusRefunded {
		t.Fatalf("refund status = %q", res2.PaymentStatus)
	}
}

// --- PayPal ----------------------------------------------------------------

func TestPaypalCheckoutAndToken(t *testing.T) {
	tokenCalls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/oauth2/token":
			tokenCalls++
			if user, pass, ok := r.BasicAuth(); !ok || user != "cid" || pass != "csecret" {
				w.WriteHeader(401)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "tok_1", "expires_in": 3600})
		case "/v2/checkout/orders":
			if r.Header.Get("Authorization") != "Bearer tok_1" {
				w.WriteHeader(401)
				return
			}
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			units, _ := body["purchase_units"].([]any)
			if len(units) != 1 {
				t.Errorf("purchase_units len = %d", len(units))
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id": "PAYID-1",
				"links": []map[string]string{
					{"rel": "approve", "href": "https://www.paypal.com/checkoutnow?token=PAYID-1"},
					{"rel": "self", "href": "https://api-m.paypal.com/v2/checkout/orders/PAYID-1"},
				},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	g := NewPaypal(map[string]string{"client_id": "cid", "client_secret": "csecret", "mode": "sandbox"}).(*PaypalGateway)
	// Override host via the shared cache-reset trick: point apiBase to the test server.
	g.hostOverride = srv.URL
	defer func() { g.hostOverride = "" }()

	url, err := g.CreateCheckout(context.Background(), paygate.Order{
		OrderID: "ORD-9", Amount: decimal.RequireFromString("19.99"),
		Currency: "USD", Description: "Pro Plan",
		RedirectURL: "https://app.example/success",
	})
	if err != nil {
		t.Fatalf("CreateCheckout: %v", err)
	}
	if url != "https://www.paypal.com/checkoutnow?token=PAYID-1" {
		t.Fatalf("url = %q", url)
	}
	if tokenCalls != 1 {
		t.Fatalf("token calls = %d (cache not used)", tokenCalls)
	}
	// Second call must reuse the cached token.
	if _, err := g.CreateCheckout(context.Background(), paygate.Order{
		OrderID: "ORD-10", Amount: decimal.NewFromInt(5), Currency: "USD", RedirectURL: "https://app.example/x",
	}); err != nil {
		t.Fatalf("second CreateCheckout: %v", err)
	}
	if tokenCalls != 1 {
		t.Fatalf("token calls after 2nd checkout = %d", tokenCalls)
	}
}
