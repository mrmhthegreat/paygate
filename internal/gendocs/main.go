// Command gendocs writes the gateway table in README.md and the reference
// page docs/gateways.md from the adapters themselves, so that they cannot
// drift apart. Run it with "go generate ./..."; CI fails when the result
// differs from what is committed.
package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"strings"

	"github.com/shopspring/decimal"

	"github.com/mrmhthegreat/paygate"
	_ "github.com/mrmhthegreat/paygate/gateways"
)

// info holds what cannot be read from the code.
type info struct {
	title, region string
	// notes are shown in the reference page: what to set up at the provider,
	// limits, and anything surprising.
	notes []string
}

const (
	dashboardHook = "Set the webhook URL in the provider's dashboard; it is not sent with the checkout."
	browserHook   = "The callback is delivered by the customer's browser. Set `WebhookHandler.ReturnURL` so that they land on a page of yours."
	formPage      = "The checkout is a form POST. Send it with `paygate.Redirect`."
)

var gateways = map[string]info{
	"aamarpay":     {"aamarPay", "Bangladesh", []string{browserHook, "The callback is unsigned, so the adapter confirms it through the transaction check API."}},
	"authorizenet": {"Authorize.Net", "United States", []string{formPage, dashboardHook, "Order ids may have at most 20 characters.", "Only settled card payments can be refunded; settlement runs daily."}},
	"benefit":      {"BenefitPay (via Checkout.com)", "Bahrain", []string{dashboardHook, "The adapter reads each payment back from the API before reporting it."}},
	"cashfree":     {"Cashfree", "India", []string{"Uses Payment Links. Refunds need the `TransactionID` from the webhook result."}},
	"cinetpay":     {"CinetPay", "West and Central Africa", []string{"Amounts must be whole numbers, and multiples of 5 except in USD.", "Payments are confirmed through the check API."}},
	"coinbase":     {"Coinbase Business", "Crypto (USDC)", []string{dashboardHook, "Uses the Checkouts API, which replaced Coinbase Commerce."}},
	"coingate":     {"CoinGate", "Crypto", []string{"An order counts as paid once the transfer is confirmed, not while it is confirming."}},
	"easebuzz":     {"Easebuzz", "India", []string{browserHook + " Set the dashboard webhook too, in case they close the page.", "`CustomerPhone` is required.", "The refund endpoint could not be checked against current public documentation. Try it in the sandbox first."}},
	"fedapay":      {"FedaPay", "West Africa", []string{"`WebhookURL` receives the customer's browser with the transaction id. Add the same URL as a webhook in the dashboard.", "Amounts are in whole francs."}},
	"flutterwave":  {"Flutterwave", "Africa", []string{dashboardHook, "Payments are confirmed through the verify API."}},
	"iyzipay":      {"iyzico", "Turkey", []string{browserHook, "iyzico requires an address and identity number that `Order` does not carry; the adapter sends placeholders. Check with iyzico that this is acceptable for your account."}},
	"khalti":       {"Khalti", "Nepal", []string{"Khalti has no server webhook. Use your webhook URL as `RedirectURL` and set `WebhookHandler.ReturnURL`.", "The order id is sent with a `~signature` suffix, visible in Khalti's dashboard.", "NPR only. Partial refunds need `CustomerPhone`."}},
	"mercado":      {"Mercado Pago", "Latin America", []string{"The adapter reads each payment back from the API before reporting it."}},
	"midtrans":     {"Midtrans", "Indonesia", []string{"`WebhookURL` overrides the dashboard notification URL.", "Amounts are in whole rupiah.", "Customer name and email are required."}},
	"mollie":       {"Mollie", "Europe", []string{"Mollie rejects webhook URLs it cannot reach, including localhost."}},
	"ozow":         {"Ozow", "South Africa", nil},
	"paiementpro":  {"PaiementPro", "West Africa", []string{"PaiementPro does not sign its callbacks. The adapter adds a secret token to the notification URL and accepts no callback without it, so query strings must reach it: use `paygate.Handler` or `paygate.ReadWebhook`."}},
	"payfast":      {"PayFast", "South Africa", []string{formPage, "ZAR only. Set a passphrase in the PayFast dashboard and here.", "Each notification is confirmed with PayFast's server."}},
	"payhere":      {"PayHere", "Sri Lanka", []string{formPage}},
	"paypal":       {"PayPal", "Global", []string{dashboardHook + " Subscribe to `CHECKOUT.ORDER.APPROVED` and the `PAYMENT.CAPTURE.*` events.", "The payment is captured when the approval event arrives. Without a working webhook no money is collected."}},
	"paystack":     {"Paystack", "Africa", []string{dashboardHook, "Webhooks are signed with the secret key; there is no separate webhook secret."}},
	"paytab":       {"PayTabs", "Middle East", []string{"Payments are confirmed through the query API."}},
	"paytm":        {"Paytm", "India", []string{formPage, browserHook, "Refunds are accepted first and completed later."}},
	"paytr":        {"PayTR", "Turkey", []string{"Order ids may contain only letters and digits.", "PayTR expects the exact response `OK`, which `paygate.Handler` sends.", "Only successful payments are reported."}},
	"razorpay":     {"Razorpay", "India", []string{dashboardHook + " Subscribe to `payment_link.paid`, `payment_link.expired`, `payment.failed` and `refund.processed`.", "Uses Payment Links. Order ids must be unique and at most 40 characters."}},
	"stripe":       {"Stripe", "Global", []string{dashboardHook + " Subscribe to `checkout.session.completed`, `checkout.session.expired`, `checkout.session.async_payment_succeeded`, `checkout.session.async_payment_failed` and `charge.refunded`."}},
	"tap":          {"Tap", "Middle East", []string{"Customer name and email are required."}},
	"toyyibpay":    {"toyyibPay", "Malaysia", []string{"MYR only. Customer email and phone are required."}},
	"vivawallet":   {"Viva.com", "Europe", []string{dashboardHook + " Viva verifies the URL with a GET request, which `paygate.Handler` answers from the `webhook_key` setting."}},
	"xendit":       {"Xendit", "Southeast Asia", []string{dashboardHook}},
	"yookassa":     {"YooKassa", "Russia", []string{dashboardHook, "RUB only."}},
}

func main() {
	names := paygate.DefaultRegistry().Names()
	var table, page strings.Builder
	fmt.Fprintf(&table, "| Gateway | Name in code | Region | Refunds |\n| --- | --- | --- | --- |\n")
	page.WriteString("<!-- Generated by internal/gendocs. Do not edit. -->\n\n# Gateways\n\n" +
		"Settings for each gateway, and what to know before you use it. **Webhook** settings are needed to receive results; without them callbacks are rejected.\n")
	for _, name := range names {
		g, _ := paygate.DefaultRegistry().Get(name)
		in, ok := gateways[name]
		if !ok {
			log.Fatalf("describe %s in internal/gendocs", name)
		}
		refunds := "API"
		if errors.Is(g.Refund(context.Background(), paygate.Order{}, decimal.Zero), paygate.ErrRefundNotSupported) {
			refunds = "Dashboard"
		}
		fmt.Fprintf(&table, "| %s | `%s` | %s | %s |\n", in.title, name, in.region, refunds)

		fmt.Fprintf(&page, "\n## %s\n\n`%s` · %s · refunds %s\n\n| Setting | Description | Needed for |\n| --- | --- | --- |\n",
			in.title, name, in.region, map[string]string{"API": "through the API", "Dashboard": "in the provider's dashboard"}[refunds])
		for _, f := range paygate.FieldsOf(g) {
			need := "optional"
			if f.Required {
				need = "checkout"
			} else if strings.HasPrefix(f.Name, "webhook_") || name == "authorizenet" && f.Name == "signature_key" {
				need = "webhook"
			}
			if name == "flutterwave" && f.Name == "webhook_hash" {
				need = "optional" // the verify API decides
			}
			fmt.Fprintf(&page, "| `%s` | %s | %s |\n", f.Name, f.Label, need)
		}
		if len(in.notes) > 0 {
			page.WriteString("\n")
		}
		for _, n := range in.notes {
			page.WriteString("- " + n + "\n")
		}
	}

	if err := os.WriteFile("docs/gateways.md", []byte(page.String()), 0o644); err != nil {
		log.Fatal(err)
	}
	const start, end = "<!-- gateways:start -->\n", "<!-- gateways:end -->"
	for _, file := range []string{"README.md", "docs/index.md"} {
		b, err := os.ReadFile(file)
		if err != nil {
			log.Fatal(err)
		}
		s := string(b)
		i, j := strings.Index(s, start), strings.Index(s, end)
		if i < 0 || j < i {
			log.Fatalf("%s: gateway markers missing", file)
		}
		s = s[:i+len(start)] + "\n" + table.String() + "\n" + s[j:]
		if err := os.WriteFile(file, []byte(s), 0o644); err != nil {
			log.Fatal(err)
		}
	}
}
