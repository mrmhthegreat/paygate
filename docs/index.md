# paygate

Take payments in any Go application through 31 providers with one small interface.

```bash
go get github.com/mrmhthegreat/paygate
```

```go
gw, err := paygate.New("stripe", settings)
url, err := gw.CreateCheckout(ctx, order)
paygate.Redirect(w, r, url)

http.Handle("/webhooks/stripe", paygate.Handler(gw, onResult))
```

- **Three methods.** Start a checkout, handle a webhook, refund.
- **Works anywhere.** Plain `net/http`, no framework, no vendor SDKs.
- **Fails closed.** A callback is reported only when its signature is valid or the provider's own API confirms it.
- **Configured at runtime.** Each gateway lists the settings it needs.

[Get started](getting-started.md){ .md-button .md-button--primary }
[Gateway settings](gateways.md){ .md-button }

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

## Contact

paygate is written by Hassaan Ahmad, [mrmhthegreat@gmail.com](mailto:mrmhthegreat@gmail.com), and released under the MIT license.
