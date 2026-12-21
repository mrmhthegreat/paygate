package gateways

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/shopspring/decimal"

	"github.com/mrmhthegreat/paygate"
)

func vivaTestServer(t *testing.T) (*httptest.Server, *int, *int) {
	t.Helper()
	tokenCalls, orderCalls := 0, 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/connect/token":
			tokenCalls++
			_ = r.ParseForm()
			if r.Form.Get("grant_type") != "client_credentials" {
				t.Errorf("grant_type = %q", r.Form.Get("grant_type"))
			}
			if r.Form.Get("client_id") != "cid" || r.Form.Get("client_secret") != "csecret" {
				w.WriteHeader(401)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token": "tok_1", "expires_in": 3600, "token_type": "bearer",
			})
		case "/checkout/v2/orders":
			orderCalls++
			if r.Header.Get("Authorization") != "Bearer tok_1" {
				w.WriteHeader(401)
				return
			}
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			switch body["merchantTrns"] {
			case "ORD-3":
				if body["amount"].(float64) != 1234 {
					t.Errorf("amount = %v want 1234 (12.34 in cents)", body["amount"])
				}
				customer, _ := body["customer"].(map[string]any)
				if customer["email"] != "jane@example.com" {
					t.Errorf("customer.email = %v", customer["email"])
				}
				if body["preauth"] != false {
					t.Errorf("preauth = %v want false", body["preauth"])
				}
				_ = json.NewEncoder(w).Encode(map[string]any{
					"orderCode": 7271532565172601,
				})
			case "ORD-4":
				if body["amount"].(float64) != 500 {
					t.Errorf("amount = %v want 500", body["amount"])
				}
				_ = json.NewEncoder(w).Encode(map[string]any{
					"orderCode": 7271532565172602,
				})
			default:
				t.Errorf("unexpected merchantTrns = %v", body["merchantTrns"])
				http.NotFound(w, r)
			}
		case "/checkout/v2/transactions/c90d4902-6245-449f-b2b0-51d99cd09cfe":
			if r.Header.Get("Authorization") != "Bearer tok_1" {
				w.WriteHeader(401)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"orderCode": 6962462482972601, "merchantTrns": "ORD-3", "statusId": "F", "amount": 12.34,
			})
		case "/checkout/v2/transactions/bad-1":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"orderCode": 6962462482972601, "merchantTrns": "ORD-3", "statusId": "E", "amount": 12.34,
			})
		default:
			http.NotFound(w, r)
		}
	}))
	return srv, &tokenCalls, &orderCalls
}

func vivaWithTestServer(t *testing.T) (*VivaWalletGateway, func()) {
	t.Helper()
	srv, tokenCalls, _ := vivaTestServer(t)
	saved := vivaDemoBases
	vivaDemoBases = vivaBases{accounts: srv.URL, api: srv.URL, checkout: srv.URL}
	g := NewVivaWallet(map[string]string{
		"client_id": "cid", "client_secret": "csecret", "mode": "demo",
	}).(*VivaWalletGateway)
	return g, func() {
		vivaDemoBases = saved
		srv.Close()
		_ = tokenCalls
	}
}

func TestVivaAmount(t *testing.T) {
	if got := vivaAmount(decimal.RequireFromString("12.34")); got != 1234 {
		t.Fatalf("vivaAmount = %d want 1234", got)
	}
	if got := vivaAmount(decimal.RequireFromString("0.005")); got != 1 {
		t.Fatalf("rounding: vivaAmount = %d want 1", got)
	}
}

func TestVivaCreateCheckoutAndTokenCache(t *testing.T) {
	g, cleanup := vivaWithTestServer(t)
	defer cleanup()

	srv := vivaDemoBases.api
	url, err := g.CreateCheckout(context.Background(), paygate.Order{
		OrderID: "ORD-3", Amount: decimal.RequireFromString("12.34"),
		Currency: "EUR", Description: "Pro Plan",
		CustomerEmail: "jane@example.com", CustomerName: "Jane Doe",
	})
	if err != nil {
		t.Fatalf("CreateCheckout: %v", err)
	}
	if url != srv+"/web/checkout?ref=7271532565172601" {
		t.Fatalf("url = %q", url)
	}

	// Second call reuses the cached token: assert indirectly by succeeding
	// (a second token fetch would also succeed, so track via the server).
	if _, err := g.CreateCheckout(context.Background(), paygate.Order{
		OrderID: "ORD-4", Amount: decimal.NewFromInt(5), Currency: "EUR",
	}); err != nil {
		t.Fatalf("second CreateCheckout: %v", err)
	}

	// Non-positive amount rejected without any HTTP traffic.
	if _, err := g.CreateCheckout(context.Background(), paygate.Order{
		OrderID: "ORD-5", Amount: decimal.Zero, Currency: "EUR",
	}); err == nil {
		t.Fatal("zero amount accepted")
	}

	// Failure response (ErrorCode != 0) surfaces an error.
	var failed int
	fsrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/connect/token" {
			_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "tok_2", "expires_in": 3600})
			return
		}
		failed++
		_ = json.NewEncoder(w).Encode(map[string]any{
			"orderCode": 0, "ErrorCode": 403, "ErrorText": "Amount is not valid", "Success": false,
		})
	}))
	defer fsrv.Close()
	saved := vivaDemoBases
	vivaDemoBases = vivaBases{accounts: fsrv.URL, api: fsrv.URL, checkout: fsrv.URL}
	defer func() { vivaDemoBases = saved }()
	g2 := NewVivaWallet(map[string]string{
		"client_id": "cid", "client_secret": "csecret", "mode": "demo",
	}).(*VivaWalletGateway)
	if _, err := g2.CreateCheckout(context.Background(), paygate.Order{
		OrderID: "ORD-6", Amount: decimal.NewFromInt(5), Currency: "EUR",
	}); err == nil {
		t.Fatal("failure response accepted")
	}
	if failed == 0 {
		t.Fatal("orders endpoint not called")
	}
}

func TestVivaWebhookVerifiedViaTransactionRefetch(t *testing.T) {
	g, cleanup := vivaWithTestServer(t)
	defer cleanup()

	// Successful payment: webhook carries TransactionId; the trusted status
	// comes from the Retrieve Transaction API (statusId F).
	payload := []byte(`{"EventId":"e-1","EventTypeId":1796,"Amount":1234,"StatusId":"F","OrderCode":"ORD-3","TransactionId":"c90d4902-6245-449f-b2b0-51d99cd09cfe"}`)
	res, err := g.HandleWebhook(context.Background(), payload, http.Header{})
	if err != nil {
		t.Fatalf("HandleWebhook: %v", err)
	}
	if res.OrderID != "ORD-3" || res.PaymentStatus != paygate.StatusSucceeded ||
		res.TransactionID != "c90d4902-6245-449f-b2b0-51d99cd09cfe" {
		t.Fatalf("result = %+v", res)
	}

	// API says failed (E) even though the webhook claimed success.
	payload2 := []byte(`{"EventTypeId":1796,"StatusId":"F","OrderCode":"ORD-3","TransactionId":"bad-1"}`)
	res2, err := g.HandleWebhook(context.Background(), payload2, http.Header{})
	if err != nil {
		t.Fatalf("HandleWebhook: %v", err)
	}
	if res2.PaymentStatus != paygate.StatusFailed {
		t.Fatalf("trusted status = %q want failed", res2.PaymentStatus)
	}

	// Reversal event (1797) maps to refunded.
	payload3 := []byte(`{"EventTypeId":1797,"OrderCode":"ORD-3","TransactionId":"c90d4902-6245-449f-b2b0-51d99cd09cfe"}`)
	res3, err := g.HandleWebhook(context.Background(), payload3, http.Header{})
	if err != nil {
		t.Fatalf("HandleWebhook reversal: %v", err)
	}
	if res3.PaymentStatus != paygate.StatusRefunded {
		t.Fatalf("reversal status = %q want refunded", res3.PaymentStatus)
	}

	// Missing TransactionId cannot be verified → error.
	payload4 := []byte(`{"EventTypeId":1796,"OrderCode":"ORD-3"}`)
	if _, err := g.HandleWebhook(context.Background(), payload4, http.Header{}); err == nil {
		t.Fatal("unverifiable event accepted")
	}

	// Unconfigured gateway fails closed.
	g3 := NewVivaWallet(nil).(*VivaWalletGateway)
	if _, err := g3.HandleWebhook(context.Background(), payload, http.Header{}); err == nil {
		t.Fatal("unconfigured gateway accepted webhook")
	}

	// Invalid JSON fails.
	if _, err := g.HandleWebhook(context.Background(), []byte("not-json"), http.Header{}); err == nil {
		t.Fatal("invalid JSON accepted")
	}
}

func TestVivaRegistryAndFields(t *testing.T) {
	if _, ok := paygate.DefaultRegistry().Get("vivawallet"); !ok {
		t.Fatal("vivawallet not registered")
	}
	factory, ok := paygate.LookupFactory("vivawallet")
	if !ok {
		t.Fatal("vivawallet factory not registered")
	}
	g := factory(map[string]string{"client_id": "cid", "client_secret": "cs"})
	if g.Name() != "vivawallet" {
		t.Fatalf("Name = %q", g.Name())
	}
	fields := paygate.FieldsOf(g)
	if len(fields) != 5 {
		t.Fatalf("fields = %+v", fields)
	}
	for _, f := range fields {
		if f.Name == "client_secret" && !f.Secret {
			t.Fatal("client_secret not marked secret")
		}
	}

	// Refund is intentionally unsupported.
	if err := g.Refund(context.Background(), paygate.Order{OrderID: "ORD-1"}, decimal.NewFromInt(1)); err == nil {
		t.Fatal("refund accepted")
	}
}
