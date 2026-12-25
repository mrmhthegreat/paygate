// Package paygate is a standalone, framework-agnostic payment gateway
// abstraction for Go.
//
// It gives any application — a web shop, a SaaS billing system, a CLI tool —
// one small contract for taking payments through many providers:
//
//	| Host application            |  paygate  |  Stripe / PayPal / Razorpay /
//	| (any Go project)            |           |  Viva Wallet / Coinbase / +27 more
//
// Every provider adapter follows the same three-step shape:
//
//  1. CreateCheckout — start a hosted checkout, return the redirect URL
//  2. HandleWebhook — verify + normalize the provider's async callback
//  3. Refund        — issue a full or partial refund
//
// The package is deliberately boring and dependency-light: everything is
// plain net/http + context.Context, money is carried as
// shopspring/decimal.Decimal, and each adapter talks directly to the
// provider's documented REST API (no vendor SDKs).
//
// # Dynamic by design
//
// Gateways register themselves on import, and New builds a configured one at
// runtime from a plain map[string]string:
//
//	import "github.com/mrmhthegreat/paygate"
//	import _ "github.com/mrmhthegreat/paygate/gateways" // registers 31 drivers
//
//	gw, err := paygate.New("stripe", settings)
//	url, err := gw.CreateCheckout(ctx, order)
//	paygate.Redirect(w, r, url)
//
// Mount Handler(gw, onResult) at your webhook URL to receive verified
// results.
package paygate

//go:generate go run ./internal/gendocs

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"sort"
	"strings"
	"sync"

	"github.com/shopspring/decimal"
)

// Order is the unified checkout payload every gateway adapter receives.
// Host applications fill it from their own order/cart/subscription rows.
type Order struct {
	// OrderID is the host's unique order reference. It travels to the
	// provider (as a reference/metadata field) and comes back in the
	// webhook so the dispatcher can find the row again.
	OrderID string
	// Amount is the total to charge, after any discounts. Adapters convert
	// it to the provider's unit (cents, paise, ... ) internally.
	Amount decimal.Decimal
	// Currency is the ISO 4217 code, e.g. "USD", "EUR", "INR".
	Currency string
	// Description is a human-readable summary (plan name, product title).
	Description string
	// CustomerEmail / CustomerName identify the buyer when the provider's
	// hosted checkout can prefill them.
	CustomerEmail string
	CustomerName  string
	// CustomerPhone is optional, but some providers (Easebuzz, toyyibPay)
	// reject a checkout without it.
	CustomerPhone string
	// RedirectURL is where the provider should send the customer after
	// completing payment (success/return URL).
	RedirectURL string
	// WebhookURL is the host endpoint that receives the provider's async
	// callback. Passed so adapters can register it where the provider
	// supports per-charge callback URLs.
	WebhookURL string
	// TransactionID carries the provider-side charge/payment reference on
	// refund calls. The host populates it from the stored order row.
	TransactionID string
}

// OrderResult is the unified webhook outcome returned by every gateway
// adapter.
type OrderResult struct {
	// OrderID matches Order.OrderID, letting the host look up its row. Stripe
	// can leave it empty for payments not created by paygate; match those by
	// TransactionID or skip them.
	OrderID string
	// PaymentStatus is one of the Status* constants.
	PaymentStatus string
	// TransactionID is the provider-side transaction reference; hosts
	// usually store it to enable later refunds.
	TransactionID string
	// RawResponse keeps the raw webhook payload for audit/debugging.
	RawResponse []byte
}

// Well-known PaymentStatus values.
const (
	StatusPending   = "pending"
	StatusSucceeded = "succeeded"
	StatusFailed    = "failed"
	StatusRefunded  = "refunded"
)

// CanTransition reports whether a stored order status should be replaced by
// a newly received one. Providers deliver events late, twice and out of order;
// this keeps a stale "pending" or "failed" from undoing a payment. Use an
// empty string for an order without a status.
func CanTransition(from, to string) bool {
	if from == to {
		return false
	}
	switch from {
	case "", StatusPending:
		return true
	case StatusFailed: // the customer may retry the same checkout
		return to == StatusSucceeded || to == StatusRefunded
	case StatusSucceeded:
		return to == StatusRefunded
	}
	return false
}

// Errors to test for with errors.Is.
var (
	// ErrUnknownGateway means no driver is registered under that name.
	ErrUnknownGateway = errors.New("paygate: unknown gateway")
	// ErrMissingSettings means a required setting is empty.
	ErrMissingSettings = errors.New("paygate: missing settings")
	// ErrRefundNotSupported means the provider has no refund API; issue the
	// refund from its dashboard.
	ErrRefundNotSupported = errors.New("paygate: refund not supported")
	// ErrIgnored is returned by HandleWebhook for a genuine notification that
	// concerns no order. Answer 200 and do nothing.
	ErrIgnored = errors.New("paygate: event ignored")
)

// PaymentGateway is the shared contract every provider adapter implements.
// Adapters must be safe for concurrent use.
type PaymentGateway interface {
	// Name returns the gateway's canonical identifier, e.g. "stripe".
	// It is used as the URL segment and the settings key prefix.
	Name() string

	// CreateCheckout initiates a checkout session with the provider and
	// returns the hosted-checkout URL the customer should be redirected to.
	CreateCheckout(ctx context.Context, order Order) (checkoutURL string, err error)

	// HandleWebhook verifies and parses the provider's async callback and
	// returns the normalized result. Adapters MUST verify authenticity
	// (HMAC signature, shared secret, or a trusted API re-fetch) and
	// return an error when verification fails — the host then rejects the
	// callback and the provider retries.
	HandleWebhook(ctx context.Context, payload []byte, headers http.Header) (OrderResult, error)

	// Refund issues a full or partial refund for a prior charge.
	// Adapters for providers without a refund API return a descriptive
	// error instead.
	Refund(ctx context.Context, order Order, amount decimal.Decimal) error
}

// Field describes one configuration entry a gateway needs (an API key, a
// secret, a mode toggle). Gateways expose their fields so host applications
// can render settings screens dynamically — no hard-coded per-gateway forms.
type Field struct {
	// Name is the settings-map key, e.g. "secret_key".
	Name string
	// Label is a short human-readable prompt, e.g. "Secret key".
	Label string
	// Secret marks values that must be masked in UIs and never logged.
	Secret bool
	// Required marks settings CreateCheckout cannot work without. New checks
	// them.
	Required bool
}

// FieldProvider is implemented by gateways that declare their settings
// fields. All built-in adapters implement it; custom gateways are encouraged
// to as well.
type FieldProvider interface {
	Fields() []Field
}

// FieldsOf returns the gateway's declared fields sorted by name, or nil when
// the gateway does not implement FieldProvider.
func FieldsOf(g PaymentGateway) []Field {
	fp, ok := g.(FieldProvider)
	if !ok {
		return nil
	}
	fields := append([]Field(nil), fp.Fields()...)
	sort.Slice(fields, func(i, j int) bool { return fields[i].Name < fields[j].Name })
	return fields
}

// Factory builds a gateway instance from a settings map (keys are Field
// names, values are strings as stored by the host — DB rows, env vars, a
// vault…). Each adapter's New(settings) constructor implements this.
type Factory func(settings map[string]string) PaymentGateway

// Registry holds all registered gateways. The default registry is
// package-level so each adapter's init() can self-register.
type Registry struct {
	mu sync.RWMutex
	m  map[string]PaymentGateway
}

// NewRegistry returns an empty registry. Useful for tests and for hosts that
// want an isolated set; production code usually uses DefaultRegistry().
func NewRegistry() *Registry {
	return &Registry{m: map[string]PaymentGateway{}}
}

// Register adds the gateway to the registry under g.Name(). Idempotent — a
// re-register overwrites the previous entry. Called by each adapter's init().
func (r *Registry) Register(g PaymentGateway) {
	if g == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.m == nil {
		r.m = map[string]PaymentGateway{}
	}
	r.m[g.Name()] = g
}

// Get returns the gateway registered under name and whether it exists.
func (r *Registry) Get(name string) (PaymentGateway, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	g, ok := r.m[name]
	return g, ok
}

// Names returns the alphabetically sorted list of registered gateway names.
func (r *Registry) Names() []string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]string, 0, len(r.m))
	for k := range r.m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// ----- package-level default registry + factory map -----

var (
	defaultRegistry = NewRegistry()

	factoryMu sync.RWMutex
	factories = map[string]Factory{}
)

// DefaultRegistry returns the package-level registry every built-in adapter's
// init() writes to. Hosts read from it to list gateways and resolve one by
// name.
func DefaultRegistry() *Registry { return defaultRegistry }

// RegisterFactory registers a Factory for a gateway name. Called by each
// adapter's init() in addition to DefaultRegistry().Register so hosts can
// build a per-request instance configured with the merchant's stored
// settings. Idempotent.
func RegisterFactory(name string, f Factory) {
	factoryMu.Lock()
	defer factoryMu.Unlock()
	factories[name] = f
}

// LookupFactory returns the Factory registered for the given name. Hosts use
// it to construct a configured adapter before dispatching CreateCheckout /
// HandleWebhook / Refund.
func LookupFactory(name string) (Factory, bool) {
	factoryMu.RLock()
	defer factoryMu.RUnlock()
	f, ok := factories[name]
	return f, ok
}

// New builds the named gateway from settings. It returns ErrUnknownGateway
// when no such driver is registered (usually a missing import of the gateways
// package) and ErrMissingSettings, naming the fields, when a required setting
// is empty.
func New(name string, settings map[string]string) (PaymentGateway, error) {
	f, ok := LookupFactory(name)
	if !ok {
		return nil, fmt.Errorf("%w: %q", ErrUnknownGateway, name)
	}
	clean := make(map[string]string, len(settings))
	for k, v := range settings {
		clean[k] = strings.TrimSpace(v) // pasted keys often carry a newline
	}
	if m, ok := clean["mode"]; ok {
		mode, err := normalizeMode(m)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		clean["mode"] = mode
	}
	g := f(clean)
	var missing []string
	for _, field := range FieldsOf(g) {
		if field.Required && clean[field.Name] == "" {
			missing = append(missing, field.Name)
		}
	}
	if len(missing) > 0 {
		return nil, fmt.Errorf("%w for %s: %s", ErrMissingSettings, name, strings.Join(missing, ", "))
	}
	return g, nil
}

// normalizeMode maps the usual spellings to "live" and "sandbox". A typo must
// not silently pick an environment, as that could charge real cards.
func normalizeMode(mode string) (string, error) {
	switch m := strings.ToLower(mode); m {
	case "", "live", "sandbox", "demo":
		return m, nil
	case "production", "prod":
		return "live", nil
	case "test", "testing", "staging", "development":
		return "sandbox", nil
	}
	return "", fmt.Errorf("paygate: unknown mode %q, want live or sandbox", mode)
}

// SettingsFromEnv collects a gateway's settings from environment variables
// named PAYGATE_<GATEWAY>_<FIELD>, for example PAYGATE_STRIPE_SECRET_KEY.
func SettingsFromEnv(name string) map[string]string {
	settings := map[string]string{}
	f, ok := LookupFactory(name)
	if !ok {
		return settings
	}
	for _, field := range FieldsOf(f(nil)) {
		if v := os.Getenv("PAYGATE_" + strings.ToUpper(name+"_"+field.Name)); v != "" {
			settings[field.Name] = v
		}
	}
	return settings
}
