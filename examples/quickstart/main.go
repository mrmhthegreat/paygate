// Command quickstart is the smallest complete paygate integration: a checkout
// endpoint and a verified webhook endpoint for whichever gateway you choose.
//
//	export PAYGATE_GATEWAY=stripe
//	export PAYGATE_STRIPE_SECRET_KEY=sk_test_...
//	export PAYGATE_STRIPE_WEBHOOK_SECRET=whsec_...
//	go run ./examples/quickstart
//
// Then open http://localhost:8080/pay?order=ORD1 in a browser. Providers can
// only deliver webhooks to a public address: set PAYGATE_BASE_URL to your
// tunnel's URL (cloudflared, ngrok) to try them.
package main

import (
	"context"
	"log"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/shopspring/decimal"

	"github.com/mrmhthegreat/paygate"
	_ "github.com/mrmhthegreat/paygate/gateways" // registers all adapters
)

// orders stands in for your database: order id → payment status.
type orders struct {
	mu     sync.Mutex
	status map[string]string
}

func (o *orders) set(id, status string) bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	if !paygate.CanTransition(o.status[id], status) {
		return false
	}
	o.status[id] = status
	return true
}

func main() {
	name := envOr("PAYGATE_GATEWAY", "stripe")
	gw, err := paygate.New(name, paygate.SettingsFromEnv(name))
	if err != nil {
		log.Printf("settings are read from PAYGATE_%s_<SETTING>", strings.ToUpper(name))
		log.Fatal(err)
	}
	baseURL := strings.TrimSuffix(envOr("PAYGATE_BASE_URL", "http://localhost:8080"), "/")
	db := &orders{status: map[string]string{}}

	http.HandleFunc("/pay", func(w http.ResponseWriter, r *http.Request) {
		id := r.URL.Query().Get("order")
		if id == "" {
			http.Error(w, "missing ?order=", http.StatusBadRequest)
			return
		}
		// Take the amount from your own records, never from the request.
		url, err := gw.CreateCheckout(r.Context(), paygate.Order{
			OrderID:       id,
			Amount:        decimal.RequireFromString("49.00"),
			Currency:      envOr("PAYGATE_CURRENCY", "USD"),
			Description:   "Quickstart order",
			CustomerName:  "Jane Doe",
			CustomerEmail: "jane@example.com",
			CustomerPhone: "5550100",
			RedirectURL:   baseURL + "/done",
			WebhookURL:    baseURL + "/webhooks/" + name,
		})
		if err != nil {
			log.Printf("checkout: %v", err)
			http.Error(w, "could not start the payment", http.StatusBadGateway)
			return
		}
		paygate.Redirect(w, r, url)
	})

	hook := paygate.Handler(gw, func(_ context.Context, gateway string, res paygate.OrderResult) error {
		if db.set(res.OrderID, res.PaymentStatus) {
			log.Printf("%s: order %s is now %s (transaction %s)",
				gateway, res.OrderID, res.PaymentStatus, res.TransactionID)
		}
		return nil
	})
	hook.OnError = func(_ *http.Request, err error) { log.Printf("webhook rejected: %v", err) }
	hook.ReturnURL = func(paygate.OrderResult) string { return baseURL + "/done" }
	http.Handle("/webhooks/"+name, hook)

	http.HandleFunc("/done", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("Thank you. The webhook confirms the payment.\n"))
	})

	addr := envOr("PAYGATE_ADDR", ":8080")
	log.Printf("%s ready: %s/pay?order=ORD1", name, baseURL)
	srv := &http.Server{Addr: addr, ReadHeaderTimeout: 10 * time.Second}
	log.Fatal(srv.ListenAndServe())
}

func envOr(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}
