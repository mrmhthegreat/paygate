package paygate

import (
	"context"
	"encoding/base64"
	"errors"
	"io"
	"net/http"
	"strings"
)

// QueryHeader is the synthetic header in which ReadWebhook passes the
// callback URL's raw query string to HandleWebhook. Some providers put data
// there, and the PaymentGateway interface only carries a body and headers.
const QueryHeader = "X-Paygate-Query"

// DefaultMaxWebhookBody is the largest callback body accepted by default.
const DefaultMaxWebhookBody = 1 << 20

// ErrBodyTooLarge is returned by ReadWebhook for oversized callbacks.
var ErrBodyTooLarge = errors.New("paygate: webhook body too large")

// ReadWebhook extracts the arguments for PaymentGateway.HandleWebhook from a
// request. The body bytes are untouched, as signature checks need them. A
// request without a body (a provider sending the browser back with GET) uses
// its query string as the payload.
func ReadWebhook(r *http.Request) (payload []byte, headers http.Header, err error) {
	return readWebhook(r, DefaultMaxWebhookBody)
}

func readWebhook(r *http.Request, limit int64) ([]byte, http.Header, error) {
	var payload []byte
	if r.Body != nil {
		var err error
		if payload, err = io.ReadAll(io.LimitReader(r.Body, limit+1)); err != nil {
			return nil, nil, err
		}
		if int64(len(payload)) > limit {
			return nil, nil, ErrBodyTooLarge
		}
	}
	headers := r.Header.Clone()
	if headers == nil {
		headers = http.Header{}
	}
	// Always overwrite: the header must never come from the client.
	headers.Set(QueryHeader, r.URL.RawQuery)
	if len(payload) == 0 {
		payload = []byte(r.URL.RawQuery)
	}
	return payload, headers, nil
}

// WebhookChallenger is implemented by gateways whose provider probes the
// webhook URL with a GET request before activating it. WebhookHandler answers
// the probe with the returned JSON.
type WebhookChallenger interface {
	WebhookChallenge() (body []byte, ok bool)
}

// WebhookHandler is an http.Handler that verifies provider callbacks and
// passes the normalized result to your code. It works with any router that
// accepts an http.Handler.
//
// Responses: 200 "OK" once OnResult returns nil or when the event concerns no
// order, 400 when verification fails, 500 when OnResult fails. Providers
// retry on anything but 200, so OnResult must be idempotent.
type WebhookHandler struct {
	// Resolve returns the configured gateway for a request. Use Handler for
	// the common case of one fixed gateway.
	Resolve func(r *http.Request) (PaymentGateway, error)
	// OnResult stores the outcome. Required.
	OnResult func(ctx context.Context, gateway string, result OrderResult) error
	// ReturnURL, when set, gives the page to show when the callback was
	// delivered by the customer's own browser. Some providers (iyzico,
	// Easebuzz, Paytm, aamarPay) only call back this way.
	ReturnURL func(result OrderResult) string
	// OnError observes rejected callbacks, for logging. Optional.
	OnError func(r *http.Request, err error)
	// MaxBody overrides DefaultMaxWebhookBody.
	MaxBody int64
}

// Handler returns a WebhookHandler for a single configured gateway.
func Handler(g PaymentGateway, onResult func(ctx context.Context, gateway string, result OrderResult) error) *WebhookHandler {
	return &WebhookHandler{
		Resolve:  func(*http.Request) (PaymentGateway, error) { return g, nil },
		OnResult: onResult,
	}
}

func (h *WebhookHandler) fail(w http.ResponseWriter, r *http.Request, code int, msg string, err error) {
	if h.OnError != nil {
		h.OnError(r, err)
	}
	// Deliberately terse: details belong in the log, not in the response.
	http.Error(w, msg, code)
}

// ServeHTTP implements http.Handler.
func (h *WebhookHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if h.Resolve == nil || h.OnResult == nil {
		h.fail(w, r, http.StatusInternalServerError, "webhook handler not configured",
			errors.New("paygate: WebhookHandler needs Resolve and OnResult"))
		return
	}
	g, err := h.Resolve(r)
	if err != nil || g == nil {
		if err == nil {
			err = ErrUnknownGateway
		}
		h.fail(w, r, http.StatusNotFound, "unknown gateway", err)
		return
	}
	if r.Method == http.MethodGet && r.URL.RawQuery == "" {
		if c, ok := g.(WebhookChallenger); ok {
			if body, ok := c.WebhookChallenge(); ok {
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write(body)
				return
			}
		}
	}
	limit := h.MaxBody
	if limit <= 0 {
		limit = DefaultMaxWebhookBody
	}
	payload, headers, err := readWebhook(r, limit)
	if err != nil {
		code := http.StatusBadRequest
		if errors.Is(err, ErrBodyTooLarge) {
			code = http.StatusRequestEntityTooLarge
		}
		h.fail(w, r, code, "unreadable callback", err)
		return
	}
	result, err := g.HandleWebhook(r.Context(), payload, headers)
	if errors.Is(err, ErrIgnored) {
		writeOK(w)
		return
	}
	if err != nil {
		h.fail(w, r, http.StatusBadRequest, "verification failed", err)
		return
	}
	if err := h.OnResult(r.Context(), g.Name(), result); err != nil {
		h.fail(w, r, http.StatusInternalServerError, "could not store result", err)
		return
	}
	if h.ReturnURL != nil && strings.Contains(r.Header.Get("Accept"), "text/html") {
		if u := h.ReturnURL(result); u != "" {
			http.Redirect(w, r, u, http.StatusSeeOther)
			return
		}
	}
	writeOK(w)
}

// writeOK sends the bare "OK" that PayTR insists on and others accept.
func writeOK(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	_, _ = io.WriteString(w, "OK")
}

const htmlDataURL = "data:text/html;base64,"

// Redirect sends the customer to the URL returned by CreateCheckout. Use it
// instead of http.Redirect: providers that only accept a form POST (PayFast,
// PayHere, Paytm, Authorize.Net) yield a self-submitting page encoded as a
// data: URL, which browsers refuse to be redirected to. Redirect serves that
// page directly.
func Redirect(w http.ResponseWriter, r *http.Request, checkoutURL string) {
	page, isForm, err := CheckoutPage(checkoutURL)
	if err != nil {
		http.Error(w, "invalid checkout URL", http.StatusInternalServerError)
		return
	}
	if !isForm {
		http.Redirect(w, r, checkoutURL, http.StatusSeeOther)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(page)
}

// CheckoutPage reports whether a checkout URL is a self-submitting form and,
// if so, returns its HTML. Use it where Redirect does not fit, for example in
// a framework that is not built on net/http.
func CheckoutPage(checkoutURL string) (html []byte, isForm bool, err error) {
	if !strings.HasPrefix(checkoutURL, htmlDataURL) {
		return nil, false, nil
	}
	html, err = base64.StdEncoding.DecodeString(strings.TrimPrefix(checkoutURL, htmlDataURL))
	return html, true, err
}
