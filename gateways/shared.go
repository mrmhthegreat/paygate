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
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/shopspring/decimal"

	"github.com/mrmhthegreat/paygate"
)

var sharedHTTPClient atomic.Pointer[http.Client]

func init() { SetHTTPClient(nil) }

// SetHTTPClient replaces the HTTP client used by every adapter, for example
// to add a proxy, tracing or a different timeout. nil restores the default (a
// 30 second timeout). Safe to call at any time.
func SetHTTPClient(c *http.Client) {
	if c == nil {
		c = &http.Client{Timeout: 30 * time.Second}
	}
	sharedHTTPClient.Store(c)
}

// doHTTP sends a request with the shared client. Transport errors are
// stripped of the request URL, because some providers put credentials in the
// query string and errors end up in logs.
func doHTTP(req *http.Request) (*http.Response, error) {
	resp, err := sharedHTTPClient.Load().Do(req)
	var ue *url.Error
	if errors.As(err, &ue) {
		return nil, fmt.Errorf("%s %s: %w", req.Method, req.URL.Host, ue.Err)
	}
	return resp, err
}

// nowFunc is overridable for tests.
var nowFunc = time.Now

// truncate shortens s to at most n bytes for error messages and logs.
func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return clip(s, n) + "..."
}

// clip cuts s to at most n bytes without splitting a character. Unlike
// truncate it adds nothing, so it is safe for fields with a length limit.
func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

// firstNonEmpty returns the first non-empty argument.
func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if v != "" {
			return v
		}
	}
	return ""
}

// splitName splits a full name into first and last name.
func splitName(full string) (first, last string) {
	parts := strings.Fields(full)
	if len(parts) == 0 {
		return "", ""
	}
	return parts[0], strings.Join(parts[1:], " ")
}

// flexString decodes a JSON string, number or null. Providers are not
// consistent about how they send ids.
type flexString string

func (f *flexString) UnmarshalJSON(b []byte) error {
	b = bytes.TrimSpace(b)
	if bytes.Equal(b, []byte("null")) {
		*f = ""
		return nil
	}
	if len(b) > 0 && b[0] == '"' {
		var s string
		if err := json.Unmarshal(b, &s); err != nil {
			return err
		}
		*f = flexString(s)
		return nil
	}
	if len(b) > 0 && (b[0] == '{' || b[0] == '[') {
		return fmt.Errorf("expected a string or number")
	}
	*f = flexString(b)
	return nil
}

// flexMap decodes a JSON object with string-like values and treats anything
// else as empty: Razorpay sends [] and null for a missing map.
type flexMap map[string]string

func (m *flexMap) UnmarshalJSON(b []byte) error {
	*m = flexMap{}
	var raw map[string]json.RawMessage
	if json.Unmarshal(b, &raw) != nil {
		return nil
	}
	for k, v := range raw {
		var s flexString
		if s.UnmarshalJSON(v) == nil {
			(*m)[k] = string(s)
		}
	}
	return nil
}

// jsonAmount renders a decimal as a JSON number without going through a
// float.
func jsonAmount(d decimal.Decimal) json.Number { return json.Number(d.String()) }

// hmacSHA256 returns the raw HMAC-SHA256 of data.
func hmacSHA256(key, data string) []byte {
	mac := hmac.New(sha256.New, []byte(key))
	mac.Write([]byte(data))
	return mac.Sum(nil)
}

// callbackToken binds values to a secret. It is used where a provider's
// callback carries nothing that proves which order it belongs to.
func callbackToken(secret string, parts ...string) string {
	return hex.EncodeToString(hmacSHA256(secret, strings.Join(parts, "\x00")))[:32]
}

// randomHex returns n random bytes in hex.
func randomHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return fmt.Sprintf("%x", time.Now().UnixNano())
	}
	return hex.EncodeToString(b)
}

// addQuery appends a parameter to a URL that may already have a query.
func addQuery(base, key, value string) string {
	sep := "?"
	if strings.Contains(base, "?") {
		sep = "&"
	}
	return base + sep + url.QueryEscape(key) + "=" + url.QueryEscape(value)
}

// callbackQuery returns the query parameters of the callback URL.
func callbackQuery(headers http.Header) url.Values {
	q, _ := url.ParseQuery(headers.Get(paygate.QueryHeader))
	return q
}

// formField is one ordered hidden input.
type formField struct{ key, value string }

// postForm returns a self-submitting HTML form as a data: URL, for providers
// that only accept a browser POST. paygate.Redirect serves it.
func postForm(action string, fields []formField) string {
	var b strings.Builder
	b.WriteString(`<!DOCTYPE html><html><head><meta charset="utf-8"><title>Redirecting</title></head><body onload="document.forms[0].submit()"><form method="POST" action="`)
	b.WriteString(html.EscapeString(action))
	b.WriteString(`">`)
	for _, f := range fields {
		b.WriteString(`<input type="hidden" name="` + html.EscapeString(f.key) + `" value="` + html.EscapeString(f.value) + `">`)
	}
	b.WriteString(`<noscript><button type="submit">Continue to payment</button></noscript></form></body></html>`)
	return "data:text/html;base64," + base64.StdEncoding.EncodeToString([]byte(b.String()))
}

// refundUnsupported is the error of adapters without a refund API.
func refundUnsupported(gateway string) error {
	return fmt.Errorf("%s: %w; issue it from the provider's dashboard", gateway, paygate.ErrRefundNotSupported)
}
