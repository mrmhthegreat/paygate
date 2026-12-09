// Command quickstart shows the smallest complete paygate integration: a
// settings-driven gateway, a checkout endpoint, and a signature-verified
// webhook endpoint.
//
// Run it with Stripe test keys:
//
//	export PAYGATE_GATEWAY=stripe
//	export PAYGATE_SECRET_KEY=sk_test_...
//	export PAYGATE_WEBHOOK_SECRET=whsec_...
//	go run ./examples/quickstart
//
// Then:
//
//	curl -i "http://localhost:8080/pay?order=ORD-1&amount=49.00"
//	# -> 303 to the hosted checkout URL
package main

import (
	"encoding/json"
	"io"
	"log"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/shopspring/decimal"

	"github.com/paygate-go/paygate"
	// Side-effect import: registers all built-in adapters in the default
	// registry. Import only the drivers you need to keep the dependency
	// surface minimal.
	_ "github.com/paygate-go/paygate/gateways"
)

func main() {
	name := envOr("PAYGATE_GATEWAY", "stripe")
	factory, ok := paygate.LookupFactory(name)
	if !ok {
		log.Fatalf("gateway %q is not registered", name)
	}

	// Build the gateway from a settings map. A real app loads these from
	// its database/settings store — see paygate.FieldsOf to render the
	// form dynamically.
	settings := map[string]string{}
	for _, field := range []string{
		"secret_key", "publishable_key", "webhook_secret",
		"client_id", "client_secret", "api_key", "api_secret",
		"mode", "network", "source_code",
	} {
		if v := os.Getenv("PAYGATE_" + strings.ToUpper(field)); v != "" {
			settings[field] = v
		}
	}
	gw := factory(settings)

	log.Printf("paygate quickstart: gateway=%s fields:", gw.Name())
	for _, f := range paygate.FieldsOf(gw) {
		log.Printf("  - %-16s %s%s", f.Name, f.Label, mask(f.Secret))
	}

	http.HandleFunc("/pay", func(w http.ResponseWriter, r *http.Request) {
		orderID := r.URL.Query().Get("order")
		if orderID == "" {
			http.Error(w, "missing ?order=", http.StatusBadRequest)
			return
		}
		amount := envOr("PAYGATE_AMOUNT", "49.00")
		if a := r.URL.Query().Get("amount"); a != "" {
			amount = a
		}
		url, err := gw.CreateCheckout(r.Context(), paygate.Order{
			OrderID:       orderID,
			Amount:        decimal.RequireFromString(amount),
			Currency:      envOr("PAYGATE_CURRENCY", "USD"),
			Description:   "paygate quickstart order " + orderID,
			CustomerEmail: r.URL.Query().Get("email"),
			RedirectURL:   "http://localhost:8080/done",
			WebhookURL:    "http://localhost:8080/webhook/" + gw.Name(),
		})
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		http.Redirect(w, r, url, http.StatusSeeOther)
	})

	// Webhook: read the RAW body first — signature verification needs the
	// exact bytes.
	http.HandleFunc("/webhook/"+gw.Name(), func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		if err != nil {
			http.Error(w, "read error", http.StatusBadRequest)
			return
		}
		result, err := gw.HandleWebhook(r.Context(), body, r.Header)
		if err != nil {
			// Bad signature/verification: reject so the provider retries.
			log.Printf("webhook rejected: %v", err)
			http.Error(w, "verification failed", http.StatusBadRequest)
			return
		}
		log.Printf("webhook: order=%s status=%s txn=%s",
			result.OrderID, result.PaymentStatus, result.TransactionID)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(result)
	})

	http.HandleFunc("/done", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("Payment redirect received. The webhook is the source of truth.\n"))
	})

	addr := envOr("PAYGATE_ADDR", ":8080")
	log.Printf("listening on %s (try: /pay?order=ORD-1)", addr)
	srv := &http.Server{
		Addr:              addr,
		ReadHeaderTimeout: 10 * time.Second,
	}
	log.Fatal(srv.ListenAndServe())
}

func envOr(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

func mask(secret bool) string {
	if secret {
		return " (secret)"
	}
	return ""
}
