# Getting started

## 1. Install

```bash
go get github.com/mrmhthegreat/paygate
```

Go 1.21 or later is required. Import the `gateways` package once, usually in `main`, to register the built-in gateways:

```go
import (
	"github.com/mrmhthegreat/paygate"
	_ "github.com/mrmhthegreat/paygate/gateways"
)
```

## 2. Configure a gateway

```go
gw, err := paygate.New("razorpay", map[string]string{
	"key_id":         "rzp_test_...",
	"key_secret":     "...",
	"webhook_secret": "...",
})
```

`New` returns an error if the name is unknown, a required setting is empty, or `mode` is misspelt. The [gateway reference](gateways.md) lists every setting.

Most gateways have a `mode` of `sandbox` or `live`. The default differs between providers, so set it explicitly.

To read the settings from the environment, name the variables `PAYGATE_<GATEWAY>_<SETTING>`:

```go
// PAYGATE_RAZORPAY_KEY_ID, PAYGATE_RAZORPAY_KEY_SECRET, ...
gw, err := paygate.New("razorpay", paygate.SettingsFromEnv("razorpay"))
```

## 3. Start a checkout

```go
url, err := gw.CreateCheckout(ctx, paygate.Order{
	OrderID:       "ORD1042",
	Amount:        decimal.RequireFromString("499.00"),
	Currency:      "INR",
	Description:   "Pro plan",
	CustomerName:  "Asha Rao",
	CustomerEmail: "asha@example.com",
	CustomerPhone: "9876543210",
	RedirectURL:   "https://app.example.com/thanks",
	WebhookURL:    "https://app.example.com/webhooks/razorpay",
})
if err != nil {
	// log it, show a friendly message
}
paygate.Redirect(w, r, url)
```

| Field | Notes |
| --- | --- |
| `OrderID` | Must be unique. Short ids of letters and digits work with every provider: some allow only 20 characters, one allows no hyphens. |
| `Amount` | In normal units, `49.00` for 49 dollars. The adapter converts it. Take it from your own records, not from the request. |
| `CustomerPhone` | Optional for most providers, required by Easebuzz and toyyibPay. |
| `RedirectURL` | Where the customer goes afterwards. |
| `WebhookURL` | Where results are sent. Must be public; use a tunnel during development. |

## 4. Receive the result

```go
http.Handle("/webhooks/razorpay", paygate.Handler(gw, onResult))

func onResult(ctx context.Context, gateway string, res paygate.OrderResult) error {
	order, err := db.Order(ctx, res.OrderID)
	if err != nil {
		return err // the provider will try again
	}
	if !paygate.CanTransition(order.Status, res.PaymentStatus) {
		return nil // duplicate or stale
	}
	return db.UpdateOrder(ctx, order.ID, res.PaymentStatus, res.TransactionID)
}
```

Many providers also need the URL entered in their dashboard. The [gateway reference](gateways.md) says which. Continue with [webhooks](webhooks.md).
