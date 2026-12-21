# Writing your own gateway

Implement four methods, and `Fields` for the settings. Your gateway can live in your own repository.

```go
type Acme struct{ apiKey, webhookSecret string }

func New(s map[string]string) paygate.PaymentGateway {
	return &Acme{apiKey: s["api_key"], webhookSecret: s["webhook_secret"]}
}

func (g *Acme) Name() string { return "acme" }

func (g *Acme) Fields() []paygate.Field {
	return []paygate.Field{
		{Name: "api_key", Label: "API key", Secret: true, Required: true},
		{Name: "webhook_secret", Label: "Webhook secret", Secret: true},
	}
}

func (g *Acme) CreateCheckout(ctx context.Context, o paygate.Order) (string, error) {
	cents := paygate.MinorUnits(o.Amount, o.Currency)
	// ...
}

func (g *Acme) HandleWebhook(ctx context.Context, body []byte, h http.Header) (paygate.OrderResult, error) {
	mac := hmac.New(sha256.New, []byte(g.webhookSecret))
	mac.Write(body)
	want := hex.EncodeToString(mac.Sum(nil))
	if g.webhookSecret == "" || !hmac.Equal([]byte(want), []byte(h.Get("X-Acme-Signature"))) {
		return paygate.OrderResult{}, errors.New("acme: bad signature")
	}
	// ...
}

func (g *Acme) Refund(ctx context.Context, o paygate.Order, amount decimal.Decimal) error {
	return paygate.ErrRefundNotSupported
}

func init() {
	paygate.DefaultRegistry().Register(New(nil))
	paygate.RegisterFactory("acme", New)
}
```

## Checklist

- **Reject a missing signature**, not only a wrong one. Skipping the check when the field is absent lets anyone mark orders as paid.
- **Reject everything when the secret is not configured.**
- **If callbacks are unsigned**, take only the payment id from them and fetch the rest, *including the order id*, from the provider's API. Otherwise a customer can pay for a cheap order and claim an expensive one.
- **An API error is an error**, never a reason to fall back on what the callback said.
- **Check the amount unit.** `MinorUnits` follows ISO 4217, but providers differ. Some want whole units, and Stripe has exceptions of its own.
- Return `paygate.ErrIgnored` for genuine events that concern no order.
- `New` must accept a nil map, and the gateway must be safe for concurrent use.

## Contributing it

Put the adapter in `gateways/<name>.go` and its settings in `gateways/fields.go`, describe it in `internal/gendocs/main.go`, add a forged callback to `TestForgedCallbacksAreRejected`, and run `go generate ./...`.
