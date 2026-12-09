# paygate

**A standalone, framework-agnostic payment gateway package for Go.**

`paygate` gives any Go application one small contract for taking payments
through many providers:

```
 your app  ──>  paygate  ──>  Stripe / PayPal / Razorpay / Viva Wallet /
                            Coinbase / Mollie / Paystack / ... 26 more
```

Every provider adapter implements the same three-step flow:

1. **`CreateCheckout`** — start a hosted checkout, get the redirect URL
2. **`HandleWebhook`** — verify + normalize the provider's async callback
3. **`Refund`** — issue a full or partial refund

No vendor SDKs, no web framework, no database: plain `net/http`,
`context.Context`, and `shopspring/decimal` for money. You bring your own
app; paygate talks to the gateways.

## Supported gateways (31)

| Gateway | Region / focus | Refund |
| --- | --- | --- |
| stripe | Global | yes |
| paypal | Global | yes |
| razorpay | India | yes |
| paystack | Nigeria / Africa | partial |
| flutterwave | Africa | yes |
| mollie | EU | yes |
| **vivawallet** | EU (Viva.com Smart Checkout) | dashboard |
| **coinbase** | Crypto (Coinbase Business Checkouts, USDC) | yes |
| coingate | Crypto | dashboard |
| aamarpay | Bangladesh | no |
| authorizenet | US | partial |
| benefit | Bahrain (BenefitPay) | no |
| cashfree | India | yes |
| cinetpay | Africa (franc zone) | no |
| easebuzz | India | partial |
| fedapay | West Africa | no |
| iyzipay | Turkey | partial |
| khalti | Nepal | no |
| mercado | Latin America | partial |
| midtrans | Indonesia | partial |
| ozow | South Africa | no |
| paiementpro | West Africa | no |
| payfast | South Africa | no |
| payhere | Sri Lanka | no |
| paytab | MENA | partial |
| paytm | India | partial |
| paytr | Turkey | no |
| tap | MENA | no |
| toyyibpay | Malaysia | no |
| xendit | Southeast Asia | partial |
| yookassa | Russia | partial |

Bold = added alongside the original set. "dashboard" = refunds must be
issued from the provider's merchant dashboard; the adapter returns a
descriptive error. "partial" = provider-side restrictions apply.

> **Coinbase note:** the classic Coinbase Commerce Charges API
> (`api.commerce.coinbase.com`) was shut down on **2026-03-31**. This
> adapter implements its replacement, the **Coinbase Business Checkouts
> API** (`business.coinbase.com/api/v1/checkouts`) with CDP API-key JWT
> authentication, checkout webhooks, and the refund endpoint.

## Install

The module path is a placeholder — when you adopt the package, change
`module github.com/paygate-go/paygate` in `go.mod` to your own repository
path (or reference it with a `replace` directive, the way the bundled ERP
application does).

```go
import (
    "github.com/paygate-go/paygate"
    _ "github.com/paygate-go/paygate/gateways" // registers all 31 adapters
)
```

## Quick start

```go
package main

import (
    "context"
    "fmt"
    "net/http"

    "github.com/paygate-go/paygate"
    _ "github.com/paygate-go/paygate/gateways"
    "github.com/shopspring/decimal"
)

func main() {
    // Resolve a gateway by name and build it from a settings map.
    factory, _ := paygate.LookupFactory("stripe")
    gw := factory(map[string]string{
        "secret_key":     "sk_test_...",
        "publishable_key": "pk_test_...",
        "webhook_secret": "whsec_...",
    })

    http.HandleFunc("/pay", func(w http.ResponseWriter, r *http.Request) {
        url, err := gw.CreateCheckout(r.Context(), paygate.Order{
            OrderID:       "ORD-1042",
            Amount:        decimal.RequireFromString("49.00"),
            Currency:      "USD",
            Description:   "Pro plan - monthly",
            CustomerEmail: "jane@example.com",
            RedirectURL:   "https://app.example.com/orders/1042",
            WebhookURL:    "https://app.example.com/webhooks/stripe",
        })
        if err != nil {
            http.Error(w, err.Error(), http.StatusInternalServerError)
            return
        }
        http.Redirect(w, r, url, http.StatusSeeOther)
    })

    // Webhooks: read the RAW body (signature verification needs it).
    http.HandleFunc("/webhooks/stripe", func(w http.ResponseWriter, r *http.Request) {
        body := readAll(r) // io.ReadAll(r.Body)
        res, err := gw.HandleWebhook(r.Context(), body, r.Header)
        if err != nil {
            http.Error(w, "bad signature", http.StatusBadRequest) // provider retries
            return
        }
        // res.OrderID, res.PaymentStatus ("succeeded"), res.TransactionID
        fmt.Fprintf(w, `{"ok":true,"order":%q,"status":%q}`, res.OrderID, res.PaymentStatus)
    })

    http.ListenAndServe(":8080", nil)
}
```

A runnable version lives in [`examples/quickstart`](examples/quickstart).

## The contract

```go
type PaymentGateway interface {
    Name() string
    CreateCheckout(ctx context.Context, order Order) (checkoutURL string, err error)
    HandleWebhook(ctx context.Context, payload []byte, headers http.Header) (OrderResult, error)
    Refund(ctx context.Context, order Order, amount decimal.Decimal) error
}
```

- `Order` carries the host's order reference, amount, currency, customer,
  redirect and webhook URLs. `TransactionID` is set on refund calls.
- `OrderResult.PaymentStatus` is one of `pending`, `succeeded`, `failed`,
  `refunded`.
- Adapters verify webhook authenticity (HMAC, shared secret, or a trusted
  API re-fetch) and **fail closed** — an error means "do not touch the
  order".

## Dynamic settings (render your own UI)

Every adapter declares the settings it needs:

```go
gw, _ := paygate.DefaultRegistry().Get("vivawallet")
for _, f := range paygate.FieldsOf(gw) {
    fmt.Println(f.Name, f.Label, f.Secret)
    // client_id    "Client ID"            false
    // client_secret "Client Secret"       true
    // source_code  "Source Code (optional)" false
    // mode         "Mode (live or demo)"  false
}
```

Store the values however you like (DB rows, env, vault), rebuild the
gateway per request with `paygate.LookupFactory(name)(settingsMap)`, and
new gateways appear in your app with zero code changes on your side.

## Webhook handling rules

1. Read the **raw** request body before anything else — HMAC signature
   checks are computed over the exact bytes.
2. Pass the original headers through (`http.Header`).
3. On error, answer **400** so the provider retries; on success, persist
   the normalized result and store `TransactionID` for later refunds.
4. Treat the redirect back from the provider as *cosmetic* — the webhook
   (or a status re-fetch) is the source of truth. Crypto and async
   providers settle late.

## Write your own driver

```go
type MyGateway struct{ apiKey string }

func NewMyGateway(settings map[string]string) paygate.PaymentGateway {
    return &MyGateway{apiKey: settings["api_key"]}
}

func (g *MyGateway) Name() string { return "mygateway" }
func (g *MyGateway) Fields() []paygate.Field {
    return []paygate.Field{{Name: "api_key", Label: "API Key", Secret: true}}
}
func (g *MyGateway) CreateCheckout(ctx context.Context, o paygate.Order) (string, error) { ... }
func (g *MyGateway) HandleWebhook(ctx context.Context, p []byte, h http.Header) (paygate.OrderResult, error) { ... }
func (g *MyGateway) Refund(ctx context.Context, o paygate.Order, a decimal.Decimal) error { ... }

func init() {
    paygate.DefaultRegistry().Register(NewMyGateway(nil))
    paygate.RegisterFactory("mygateway", NewMyGateway)
}
```

Register it from your own package — the registry is open at runtime, so
private/company gateways need no fork.

## Testing

Each adapter keeps its API base in a package-level variable, so tests
point it at an `httptest.Server` and exercise the full request/response
path — see `gateways/*_test.go`:

```bash
go test ./...
```

## Layout

```
paygate.go            core: Order, OrderResult, statuses, Gateway interface,
                      Field descriptors, Registry, Factory
gateways/<name>.go    one adapter per provider (31)
gateways/shared.go    shared HTTP client + helpers
examples/quickstart   runnable minimal server
```

## References

- Stripe — https://stripe.com/docs/api and webhooks signature docs
- PayPal — https://developer.paypal.com/api/rest/
- Viva Wallet — https://developer.viva.com (Smart Checkout, Webhooks for
  payments, Retrieve Transaction)
- Coinbase Business — https://docs.cdp.coinbase.com/coinbase-business/checkout-apis
  (Checkouts API, Webhooks, Refund Checkout, Migrate from Commerce)
- CoinGate, Mollie, Razorpay, Paystack, ... — see each adapter's header
  comment for the endpoints it calls.

## License

MIT — see [LICENSE](LICENSE).
