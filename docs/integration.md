# Using it in your project

## Routers

`paygate.Handler` returns an `http.Handler`, and `paygate.Redirect` takes the usual writer and request.

=== "Chi / net/http"

    ```go
    r.Handle("/webhooks/stripe", paygate.Handler(gw, onResult))
    ```

=== "Gin"

    ```go
    r.Any("/webhooks/stripe", gin.WrapH(paygate.Handler(gw, onResult)))

    r.POST("/pay", func(c *gin.Context) {
        // ...
        paygate.Redirect(c.Writer, c.Request, url)
    })
    ```

=== "Echo"

    ```go
    e.Any("/webhooks/stripe", echo.WrapHandler(paygate.Handler(gw, onResult)))

    e.POST("/pay", func(c echo.Context) error {
        // ...
        paygate.Redirect(c.Response(), c.Request(), url)
        return nil
    })
    ```

=== "Fiber"

    ```go
    app.All("/webhooks/stripe", adaptor.HTTPHandler(paygate.Handler(gw, onResult)))

    app.Post("/pay", func(c *fiber.Ctx) error {
        // ...
        page, isForm, err := paygate.CheckoutPage(url)
        if err != nil {
            return err
        }
        if isForm {
            return c.Type("html").Send(page)
        }
        return c.Redirect(url, fiber.StatusSeeOther)
    })
    ```

Allow GET as well as POST on the webhook route. Some providers use GET.

Middleware that reads the request body before paygate must put it back unchanged, or signatures will not match.

## JSON APIs and single-page apps

Return the checkout URL to the browser. If `paygate.CheckoutPage(url)` reports a form, serve that HTML from a route of yours and send the browser there, because browsers do not navigate to `data:` addresses.

## A settings screen

Each gateway describes its settings:

```go
for _, name := range paygate.DefaultRegistry().Names() {
	gw, _ := paygate.DefaultRegistry().Get(name)
	for _, f := range paygate.FieldsOf(gw) {
		// f.Name, f.Label, f.Secret (use a password input), f.Required
	}
}
```

New gateways then appear in your application without further code. Encrypt the values marked `Secret` when you store them.

## Several gateways or merchants

Look the gateway up for each request:

```go
h := &paygate.WebhookHandler{
	Resolve: func(r *http.Request) (paygate.PaymentGateway, error) {
		name := r.PathValue("gateway") // Go 1.22; or your router's equivalent
		settings, err := db.GatewaySettings(r.Context(), r.PathValue("merchant"), name)
		if err != nil {
			return nil, err
		}
		return paygate.New(name, settings)
	},
	OnResult: onResult,
}
http.Handle("/webhooks/{merchant}/{gateway}", h)
```

`OnResult` receives only the order id, so make order ids unique across merchants, or check in it that the order belongs to the merchant in the URL.

## HTTP client

All gateways share one client with a 30 second timeout. Replace it to add a proxy, tracing or metrics:

```go
gateways.SetHTTPClient(&http.Client{Timeout: 10 * time.Second, Transport: myTransport})
```

The same function lets you fake a provider in your tests.
