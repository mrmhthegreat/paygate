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

	"github.com/paygate-go/paygate"
)

// --- Stripe signature -------------------------------------------------

func TestVerifyStripeSignature(t *testing.T) {
	secret := "whsec_test123"
	payload := []byte(`{"id":"evt_1","type":"checkout.session.completed"}`)
	timestamp := strconv.FormatInt(time.Now().Unix(), 10)
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(timestamp))
	mac.Write([]byte("\n"))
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
	mac.Write([]byte("\n"))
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
	mac2.Write([]byte("\n"))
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

// --- Razorpay ------------------------------------------------------------

func TestRazorpaySignatureAndWebhook(t *testing.T) {
	secret := "rzp_secret"
	g := NewRazorpay(map[string]string{"key_id": "rzp_test", "key_secret": secret, "webhook_secret": secret}).(*RazorpayGateway)

	payload, _ := json.Marshal(map[string]any{
		"event": "paygate.captured",
		"payload": map[string]any{
			"payment": map[string]any{
				"entity": map[string]any{
					"id":       "pay_123",
					"order_id": "order_abc",
					"status":   "captured",
					"notes":    map[string]any{"order_id": "ORD-99"},
				},
			},
		},
	})
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(payload)
	sig := hex.EncodeToString(mac.Sum(nil))

	h := http.Header{}
	h.Set("X-Razorpay-Signature", sig)
	res, err := g.HandleWebhook(context.Background(), payload, h)
	if err != nil {
		t.Fatalf("HandleWebhook: %v", err)
	}
	if res.OrderID != "ORD-99" || res.TransactionID != "pay_123" || res.PaymentStatus != paygate.StatusSucceeded {
		t.Fatalf("result = %+v", res)
	}

	// Bad signature must be rejected.
	h.Set("X-Razorpay-Signature", "deadbeef")
	if _, err := g.HandleWebhook(context.Background(), payload, h); err == nil {
		t.Fatal("bad signature accepted")
	}
}

func TestRazorpayCreateCheckout(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/orders" {
			http.NotFound(w, r)
			return
		}
		_ = r.ParseForm()
		if r.Form.Get("amount") != "50000" {
			t.Errorf("amount = %q want 50000 (500.00 INR in paise)", r.Form.Get("amount"))
		}
		if r.Form.Get("receipt") != "ORD-7" {
			t.Errorf("receipt = %q", r.Form.Get("receipt"))
		}
		if user, pass, ok := r.BasicAuth(); !ok || user != "rzp_key" || pass != "rzp_secret" {
			w.WriteHeader(401)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"id": "order_abc123", "status": "created"})
	}))
	defer srv.Close()
	razorpayAPIBase = srv.URL
	defer func() { razorpayAPIBase = "https://api.razorpay.com/v1" }()

	g := NewRazorpay(map[string]string{"key_id": "rzp_key", "key_secret": "rzp_secret"})
	url, err := g.CreateCheckout(context.Background(), paygate.Order{
		OrderID: "ORD-7", Amount: decimal.RequireFromString("500.00"), Currency: "INR",
	})
	if err != nil {
		t.Fatalf("CreateCheckout: %v", err)
	}
	want := "https://checkout.razorpay.com/v1/checkout.js?order_id=order_abc123&key_id=rzp_key"
	if url != want {
		t.Fatalf("url = %q want %q", url, want)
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
		OrderID: "ORD-10", Amount: decimal.NewFromInt(5), Currency: "USD",
	}); err != nil {
		t.Fatalf("second CreateCheckout: %v", err)
	}
	if tokenCalls != 1 {
		t.Fatalf("token calls after 2nd checkout = %d", tokenCalls)
	}
}

func TestPaypalWebhookVerify(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/notifications/verify-webhook-signature" {
			http.NotFound(w, r)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"verification_status": "SUCCESS"})
	}))
	defer srv.Close()

	g := NewPaypal(map[string]string{"client_id": "cid", "client_secret": "cs", "webhook_id": "WH-1"}).(*PaypalGateway)
	g.hostOverride = srv.URL

	h := http.Header{}
	h.Set("Paypal-Transmission-Id", "T-1")
	h.Set("Paypal-Auth-Algo", "RSA-SHA256")
	h.Set("Paypal-Transmission-Sig", "sig")
	h.Set("Paypal-Transmission-Time", "2026-12-05T00:00:00Z")

	payload, _ := json.Marshal(map[string]any{
		"event_type": "CHECKOUT.ORDER.APPROVED",
		"resource": map[string]any{
			"id": "CAP-1",
			"supplementary_data": map[string]any{
				"related_ids": map[string]string{"order_id": "ORD-9"},
			},
		},
	})
	res, err := g.HandleWebhook(context.Background(), payload, h)
	if err != nil {
		t.Fatalf("HandleWebhook: %v", err)
	}
	if res.OrderID != "ORD-9" || res.PaymentStatus != paygate.StatusSucceeded || res.TransactionID != "CAP-1" {
		t.Fatalf("result = %+v", res)
	}

	// Missing headers rejected.
	h2 := http.Header{}
	if _, err := g.HandleWebhook(context.Background(), payload, h2); err == nil {
		t.Fatal("missing headers accepted")
	}
}
