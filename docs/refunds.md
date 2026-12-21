# Refunds

```go
err := gw.Refund(ctx, paygate.Order{
	OrderID:       order.ID,
	Amount:        order.Total,
	Currency:      order.Currency,
	TransactionID: order.TransactionID, // from the webhook result
}, decimal.RequireFromString("10.00"))

if errors.Is(err, paygate.ErrRefundNotSupported) {
	// refund it in the provider's dashboard
}
```

- `TransactionID` is the value your webhook function received. Keep it with the order.
- Pass `order.Total` for a full refund. Some gateways also accept a zero amount as "everything", but not all.
- `nil` means that the provider accepted the refund. With several providers the money moves later, and a `StatusRefunded` webhook follows.
- **Do not repeat a refund automatically after a timeout.** The first request may have gone through. Check the provider's dashboard first.

The [gateway table](index.md#gateways) shows which providers support refunds through the API.
