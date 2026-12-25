package gateways

import (
	"testing"

	"github.com/mrmhthegreat/paygate"
)

// TestAllBuiltinsRegistered guards the built-in driver set: every adapter
// must self-register both a gateway instance and a factory.
func TestAllBuiltinsRegistered(t *testing.T) {
	want := []string{
		"aamarpay", "authorizenet", "benefit", "cashfree", "cinetpay",
		"coingate", "coinbase", "easebuzz", "fedapay", "flutterwave",
		"iyzipay", "khalti", "mercado", "midtrans", "mollie", "ozow",
		"paiementpro", "payfast", "payhere", "paystack", "paytab", "paytm",
		"paytr", "paypal", "razorpay", "stripe", "tap", "toyyibpay",
		"vivawallet", "xendit", "yookassa",
	}
	for _, name := range want {
		if _, ok := paygate.DefaultRegistry().Get(name); !ok {
			t.Errorf("gateway %q not registered", name)
		}
		if _, ok := paygate.LookupFactory(name); !ok {
			t.Errorf("factory %q not registered", name)
		}
	}
	// Nothing unexpected registered either way: 31 built-ins total.
	if got := len(paygate.DefaultRegistry().Names()); got != 31 {
		t.Fatalf("registered gateways = %d want 31 (%v)", got, paygate.DefaultRegistry().Names())
	}
}
