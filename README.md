# paygate

[![CI](https://github.com/mrmhthegreat/paygate/actions/workflows/ci.yml/badge.svg)](https://github.com/mrmhthegreat/paygate/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/mrmhthegreat/paygate)](https://github.com/mrmhthegreat/paygate/releases)
[![Go Reference](https://pkg.go.dev/badge/github.com/mrmhthegreat/paygate.svg)](https://pkg.go.dev/github.com/mrmhthegreat/paygate)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

Take payments in any Go application through 31 providers with one small interface.

- **Three methods.** Start a checkout, handle a webhook, refund.
- **Works anywhere.** Plain `net/http`, no framework, no vendor SDKs. One dependency, [`shopspring/decimal`](https://github.com/shopspring/decimal), so money is never a float.
- **Fails closed.** A callback is reported only when its signature is valid or the provider's own API confirms it.
- **Configured at runtime.** Settings are a `map[string]string`, and each gateway lists the ones it needs, so you can build a settings screen from it.

**[Documentation](https://mrmhthegreat.github.io/paygate/)** · [Gateways and settings](docs/gateways.md) · [Example](examples/quickstart/main.go)

## Install

```bash
go get github.com/mrmhthegreat/paygate
```

Requires Go 1.21 or later.

## Quick start

```go
package main

import (
	"context"
	"log"
	"net/http"

	"github.com/mrmhthegreat/paygate"
	_ "github.com/mrmhthegreat/paygate/gateways" // registers all gateways
	"github.com/shopspring/decimal"
)

func main() {
	gw, err := paygate.New("stripe", map[string]string{
		"secret_key":     "sk_test_...",
		"webhook_secret": "whsec_...",
	})
	if err != nil {
		log.Fatal(err)
	}

	http.HandleFunc("/pay", func(w http.ResponseWriter, r *http.Request) {
		url, err := gw.CreateCheckout(r.Context(), paygate.Order{
			OrderID:       "ORD1042",
			Amount:        decimal.RequireFromString("49.00"),
			Currency:      "USD",
			Description:   "Pro plan",
			CustomerName:  "Jane Doe",
			CustomerEmail: "jane@example.com",
			RedirectURL:   "https://app.example.com/thanks",
			WebhookURL:    "https://app.example.com/webhooks/stripe",
		})
		if err != nil {
			log.Print(err)
			http.Error(w, "could not start the payment", http.StatusBadGateway)
			return
		}
		paygate.Redirect(w, r, url) // not http.Redirect, see below
	})

	http.Handle("/webhooks/stripe", paygate.Handler(gw,
		func(ctx context.Context, gateway string, res paygate.OrderResult) error {
			// Verified. Store res.PaymentStatus and res.TransactionID for
			// res.OrderID. Return an error to have the provider try again.
			log.Printf("%s: %s is %s", gateway, res.OrderID, res.PaymentStatus)
			return nil
		}))

	log.Fatal(http.ListenAndServe(":8080", nil))
}
```

Run the example with your own test keys:

```bash
export PAYGATE_GATEWAY=stripe
export PAYGATE_STRIPE_SECRET_KEY=sk_test_...
export PAYGATE_STRIPE_WEBHOOK_SECRET=whsec_...
go run ./examples/quickstart
```

## Four rules

1. **The webhook decides, not the redirect.** Customers close tabs, and anyone can open your thank-you page.
2. **Results arrive more than once and out of order.** Check `paygate.CanTransition(old, new)` before you update an order.
3. **Use `paygate.Redirect`.** Some providers only accept a form POST. `Redirect` serves that form; `http.Redirect` would fail.
4. **Store `TransactionID`.** Refunds need it.

## Gateways

<!-- gateways:start -->

| Gateway | Name in code | Region | Refunds |
| --- | --- | --- | --- |
| aamarPay | `aamarpay` | Bangladesh | Dashboard |
| Authorize.Net | `authorizenet` | United States | API |
| BenefitPay (via Checkout.com) | `benefit` | Bahrain | API |
| Cashfree | `cashfree` | India | API |
| CinetPay | `cinetpay` | West and Central Africa | Dashboard |
| Coinbase Business | `coinbase` | Crypto (USDC) | API |
| CoinGate | `coingate` | Crypto | Dashboard |
| Easebuzz | `easebuzz` | India | API |
| FedaPay | `fedapay` | West Africa | API |
| Flutterwave | `flutterwave` | Africa | API |
| iyzico | `iyzipay` | Turkey | API |
| Khalti | `khalti` | Nepal | API |
| Mercado Pago | `mercado` | Latin America | API |
| Midtrans | `midtrans` | Indonesia | API |
| Mollie | `mollie` | Europe | API |
| Ozow | `ozow` | South Africa | Dashboard |
| PaiementPro | `paiementpro` | West Africa | Dashboard |
| PayFast | `payfast` | South Africa | Dashboard |
| PayHere | `payhere` | Sri Lanka | Dashboard |
| PayPal | `paypal` | Global | API |
| Paystack | `paystack` | Africa | API |
| PayTabs | `paytab` | Middle East | API |
| Paytm | `paytm` | India | API |
| PayTR | `paytr` | Turkey | API |
| Razorpay | `razorpay` | India | API |
| Stripe | `stripe` | Global | API |
| Tap | `tap` | Middle East | API |
| toyyibPay | `toyyibpay` | Malaysia | Dashboard |
| Viva.com | `vivawallet` | Europe | Dashboard |
| Xendit | `xendit` | Southeast Asia | API |
| YooKassa | `yookassa` | Russia | API |

<!-- gateways:end -->

"Dashboard" means the provider has no refund API or the adapter does not use it: `Refund` returns `paygate.ErrRefundNotSupported`. Settings and provider quirks are in the [gateway reference](docs/gateways.md).

> **Test before you go live.** The adapters are tested against simulated provider responses, not against live accounts. Make a payment and a refund in your provider's sandbox first.

## Documentation

- [Getting started](docs/getting-started.md)
- [Webhooks](docs/webhooks.md)
- [Refunds](docs/refunds.md)
- [Using it in your project](docs/integration.md): Gin, Echo, Chi, Fiber, settings screens, several merchants
- [Writing your own gateway](docs/custom-gateways.md)
- [Upgrading](docs/upgrading.md) from the version before 0.1.0

## Contributing

Bug reports and pull requests are welcome; see [CONTRIBUTING.md](CONTRIBUTING.md). Report security problems privately, as described in [SECURITY.md](SECURITY.md).

## Author

**Hassaan Ahmad** · [mrmhthegreat@gmail.com](mailto:mrmhthegreat@gmail.com) · [@mrmhthegreat](https://github.com/mrmhthegreat)

## License

[MIT](LICENSE)
