# Webhooks

`paygate.Handler` reads the request, has the gateway verify it, and calls your function with the result.

| Outcome | Response |
| --- | --- |
| Verified, and your function returned `nil` | `200 OK` |
| Genuine, but about no order of yours | `200 OK`, your function is not called |
| Signature wrong, or the provider does not confirm the payment | `400` |
| Your function returned an error | `500`, so the provider tries again |

## Statuses

| Constant | Meaning |
| --- | --- |
| `StatusPending` | Not decided yet: a bank transfer, a crypto payment being confirmed, a card under review |
| `StatusSucceeded` | Paid. Deliver the order. |
| `StatusFailed` | Declined, cancelled or expired. The customer may still retry and succeed. |
| `StatusRefunded` | Refunded, fully or in part, or charged back |

## Make it idempotent

Providers send the same event several times, and a `pending` can arrive after the `succeeded`. Check before you write:

```go
if !paygate.CanTransition(order.Status, res.PaymentStatus) {
	return nil
}
```

Do this check and the update in one database transaction, so that two deliveries at once cannot both deliver the order.

## Callbacks through the browser

aamarPay, Easebuzz, iyzico, Khalti and Paytm have the customer's own browser deliver the result. Set `ReturnURL` so that the customer lands on a page rather than on a bare "OK":

```go
h := paygate.Handler(gw, onResult)
h.ReturnURL = func(res paygate.OrderResult) string {
	return "/orders/" + url.PathEscape(res.OrderID)
}
h.OnError = func(r *http.Request, err error) {
	slog.Warn("payment callback rejected", "err", err)
}
```

These callbacks come from another site, so exclude the route from your CSRF protection.

## Without net/http handlers

Call the gateway yourself. `ReadWebhook` keeps the body unchanged, which signatures depend on, and includes the query string, which some providers use:

```go
payload, headers, err := paygate.ReadWebhook(r)
res, err := gw.HandleWebhook(ctx, payload, headers)
switch {
case errors.Is(err, paygate.ErrIgnored):
	// answer 200
case err != nil:
	// answer 400
}
```

If no `*http.Request` is available, pass the raw body and headers, and set the header `paygate.QueryHeader` to the raw query string. When the body is empty, pass the query string as the payload.
