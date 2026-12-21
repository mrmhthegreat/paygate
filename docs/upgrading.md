# Upgrading

This page is for code written against paygate before version 0.1.0.

## Required

**Change the import path.** `github.com/paygate-go/paygate` was a placeholder that could not be installed. Replace it with `github.com/mrmhthegreat/paygate` and remove any `replace` line from your `go.mod`:

```bash
grep -rl 'github.com/paygate-go/paygate' --include='*.go' . \
  | xargs sed -i 's#github.com/paygate-go/paygate#github.com/mrmhthegreat/paygate#g'
go get github.com/mrmhthegreat/paygate && go mod tidy
```

**Send customers with `paygate.Redirect`** instead of `http.Redirect`.

**Treat `paygate.ErrIgnored` as success** if you call `HandleWebhook` yourself, or switch to `paygate.Handler`.

**Pass the query string along** if you call `HandleWebhook` yourself. Use `paygate.ReadWebhook`.

## Check your past payments

Earlier versions sent some amounts in the wrong unit. If you took real payments with one of these, compare the amounts with your records:

| Gateway | What was sent |
| --- | --- |
| Midtrans, FedaPay (XOF) | 100 times the price |
| CinetPay (USD, EUR) | 100 times the price |
| PayTR | 1/100 of the price |
| BenefitPay (BHD) | 1/10 of the price |
| Stripe (BRL, UGX) | 1/100 of the price |
| Xendit | The right number, without its currency |

Earlier versions also accepted unverified callbacks for aamarPay, BenefitPay, CoinGate, Easebuzz, FedaPay, Mercado Pago, Midtrans, Ozow, PaiementPro, PayHere and PayTR. For iyzico, toyyibPay, Flutterwave, Khalti and PayTabs, a real payment for one order could be presented as payment for another. **Check that orders marked as paid through these really appear in the provider's dashboard.**

## Changed per gateway

| Gateway | Change |
| --- | --- |
| PayPal | Payments are now captured. Subscribe the webhook to `CHECKOUT.ORDER.APPROVED`. `OrderID` in results is yours, no longer PayPal's. |
| Razorpay | Uses Payment Links. Subscribe the webhook to the `payment_link.*` events. |
| PaiementPro | Needs the new setting `callback_secret` (or `api_key`). |
| Easebuzz, toyyibPay | `CustomerPhone` is required. |
| Flutterwave, CoinGate, BenefitPay, Authorize.Net | Customers return to `RedirectURL`, no longer to `WebhookURL`. |
| Viva.com | `OrderID` in results is yours, no longer Viva's order code. |
| Cashfree | `TransactionID` is Cashfree's order id, which refunds need. |
| iyzico | `TransactionID` is the payment transaction id, which refunds need. |
| Khalti | `TransactionID` is now also what refunds use. Checkouts started before the upgrade cannot be confirmed after it. |
| toyyibPay | `payment_channel` follows toyyibPay's numbering: 0 FPX, 1 card, 2 both. |
