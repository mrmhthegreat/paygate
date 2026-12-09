// Package gateways contains the built-in paygate adapters — one file per
// provider, each implementing paygate.PaymentGateway and self-registering in
// its init().
//
// Every adapter is a thin, dependency-free REST client:
//
//   - settings arrive as a map[string]string built by the host (see each
//     adapter's New() doc comment for its keys),
//   - CreateCheckout talks to the provider's documented API and returns the
//     hosted-checkout URL,
//   - HandleWebhook verifies authenticity (HMAC / shared secret / trusted
//     API re-fetch) before normalizing the event,
//   - Refund issues full or partial refunds where the provider exposes an
//     API.
//
// API hosts are package-level vars so tests can point them at an
// httptest.Server.
package gateways

import (
	"net/http"
	"time"
)

// sharedHTTPClient is shared by all gateway adapters (keep-alive pooling).
var sharedHTTPClient = &http.Client{Timeout: 30 * time.Second}

// truncate shortens s to at most n characters for error messages and logs.
func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}
