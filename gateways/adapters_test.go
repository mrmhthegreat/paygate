package gateways

import (
	"context"
	"crypto/hmac"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/shopspring/decimal"

	"github.com/mrmhthegreat/paygate"
)

// api replaces the network. Handlers are matched by a substring of
// "METHOD url"; anything else fails like an unknown object would.
type api struct {
	t        *testing.T
	handlers map[string]string
	requests []apiRequest
}

type apiRequest struct {
	line, body string
	header     http.Header
}

func (a *api) RoundTrip(r *http.Request) (*http.Response, error) {
	var body []byte
	if r.Body != nil {
		body, _ = io.ReadAll(r.Body)
	}
	line := r.Method + " " + r.URL.String()
	a.requests = append(a.requests, apiRequest{line, string(body), r.Header})
	code, reply := 404, `{"message":"not found"}`
	best := -1
	for k, v := range a.handlers {
		if strings.Contains(line, k) && len(k) > best {
			best, code, reply = len(k), 200, v
		}
	}
	return &http.Response{StatusCode: code, Status: http.StatusText(code), Header: http.Header{},
		Body: io.NopCloser(strings.NewReader(reply)), Request: r}, nil
}

func (a *api) last() apiRequest {
	a.t.Helper()
	if len(a.requests) == 0 {
		a.t.Fatal("no request sent")
	}
	return a.requests[len(a.requests)-1]
}

func (a *api) lastJSON() map[string]any {
	a.t.Helper()
	d := json.NewDecoder(strings.NewReader(a.last().body))
	d.UseNumber()
	m := map[string]any{}
	if err := d.Decode(&m); err != nil {
		a.t.Fatalf("request body %q: %v", a.last().body, err)
	}
	return m
}

func (a *api) lastForm() url.Values {
	v, _ := url.ParseQuery(a.last().body)
	return v
}

func fakeAPI(t *testing.T, handlers map[string]string) *api {
	a := &api{t: t, handlers: handlers}
	SetHTTPClient(&http.Client{Transport: a})
	t.Cleanup(func() { SetHTTPClient(nil) })
	return a
}

// testGateway builds a gateway with a dummy value for every setting.
func testGateway(t *testing.T, name string, extra ...string) paygate.PaymentGateway {
	t.Helper()
	f, _ := paygate.LookupFactory(name)
	s := map[string]string{}
	for _, field := range paygate.FieldsOf(f(nil)) {
		if field.Name != "mode" {
			s[field.Name] = "0123456789abcdef"
		}
	}
	for i := 0; i+1 < len(extra); i += 2 {
		s[extra[i]] = extra[i+1]
	}
	g, err := paygate.New(name, s)
	if err != nil {
		t.Fatal(err)
	}
	return g
}

func testOrder(amount, currency string) paygate.Order {
	return paygate.Order{
		OrderID: "ORD1", Amount: decimal.RequireFromString(amount), Currency: currency,
		Description: "Pro plan", CustomerName: "Jane van Doe", CustomerEmail: "jane@example.com",
		CustomerPhone: "9800000000", RedirectURL: "https://shop.example/done",
		WebhookURL: "https://shop.example/hook",
	}
}

func hook(g paygate.PaymentGateway, payload string, header ...string) (paygate.OrderResult, error) {
	h := http.Header{}
	for i := 0; i+1 < len(header); i += 2 {
		h.Set(header[i], header[i+1])
	}
	return g.HandleWebhook(context.Background(), []byte(payload), h)
}

func wantResult(t *testing.T, res paygate.OrderResult, err error, order, status, txn string) {
	t.Helper()
	if err != nil {
		t.Fatalf("HandleWebhook: %v", err)
	}
	if res.OrderID != order || res.PaymentStatus != status || res.TransactionID != txn {
		t.Fatalf("got %s/%s/%s, want %s/%s/%s",
			res.OrderID, res.PaymentStatus, res.TransactionID, order, status, txn)
	}
}

func TestEveryGatewayDeclaresFields(t *testing.T) {
	for _, name := range paygate.DefaultRegistry().Names() {
		g, _ := paygate.DefaultRegistry().Get(name)
		required := 0
		for _, f := range paygate.FieldsOf(g) {
			if f.Label == "" {
				t.Errorf("%s.%s has no label", name, f.Name)
			}
			if f.Required {
				required++
			}
		}
		if required == 0 {
			t.Errorf("%s declares no required settings", name)
		}
		if _, err := paygate.New(name, nil); !errors.Is(err, paygate.ErrMissingSettings) {
			t.Errorf("%s without settings: %v", name, err)
		}
	}
}

// TestForgedCallbacksAreRejected posts "payment succeeded" messages without a
// valid signature to every gateway, while the provider's API does not know
// the payment. None may yield a result.
func TestForgedCallbacksAreRejected(t *testing.T) {
	forged := map[string]string{
		"aamarpay":     "mer_txnid=ORD1&pay_status=Successful&return_type=success&pg_txnid=1",
		"authorizenet": `{"eventType":"net.authorize.payment.authcapture.created","payload":{"id":"1","invoiceNumber":"ORD1"}}`,
		"benefit":      `{"type":"payment_captured","data":{"id":"pay_1","reference":"ORD1","status":"Captured"}}`,
		"cashfree":     `{"type":"PAYMENT_LINK_EVENT","data":{"link_id":"ORD1","link_status":"PAID"}}`,
		"cinetpay":     "cpm_trans_id=ORD1&cpm_result=00",
		"coinbase":     `{"id":"1","eventType":"checkout.payment.success","metadata":{"order_id":"ORD1"}}`,
		"coingate":     "id=1&order_id=ORD1&status=paid",
		"easebuzz":     "txnid=ORD1&status=success&easepay_id=1",
		"fedapay":      "id=1&order_id=ORD1&status=approved",
		"flutterwave":  `{"event":"charge.completed","data":{"id":1,"tx_ref":"ORD1","status":"successful"}}`,
		"iyzipay":      "token=t&order_id=ORD1&status=success",
		"khalti":       "pidx=p&purchase_order_id=ORD1&status=Completed",
		"mercado":      "status=approved&external_reference=ORD1&payment_id=1",
		"midtrans":     "order_id=ORD1&transaction_status=settlement",
		"mollie":       "id=tr_1",
		"ozow":         "TransactionReference=ORD1&Status=Complete&TransactionId=1",
		"paiementpro":  "returnContext=ORD1&order_id=ORD1&responsecode=0",
		"payfast":      "m_payment_id=ORD1&payment_status=COMPLETE&merchant_id=0123456789abcdef",
		"payhere":      "order_id=ORD1&status_code=2&payment_id=1",
		"paypal":       `{"event_type":"PAYMENT.CAPTURE.COMPLETED","resource":{"id":"1","custom_id":"ORD1"}}`,
		"paystack":     `{"event":"charge.success","data":{"reference":"ORD1","id":1}}`,
		"paytab":       `{"tran_ref":"1","cart_id":"ORD1","payment_result":{"response_status":"A"}}`,
		"paytm":        "ORDERID=ORD1&STATUS=TXN_SUCCESS&TXNID=1",
		"paytr":        "merchant_oid=1&callback_id=ORD1&status=success&success=1",
		"razorpay":     `{"event":"payment.captured","payload":{"payment":{"entity":{"id":"pay_1","notes":{"order_id":"ORD1"}}}}}`,
		"stripe":       `{"type":"checkout.session.completed","data":{"object":{"client_reference_id":"ORD1"}}}`,
		"tap":          `{"id":"chg_1","status":"CAPTURED","reference":{"order":"ORD1"}}`,
		"toyyibpay":    "billcode=b&order_id=ORD1&status_id=1",
		"vivawallet":   `{"EventTypeId":1796,"EventData":{"TransactionId":"1","MerchantTrns":"ORD1","StatusId":"F"}}`,
		"xendit":       `{"id":"1","external_id":"ORD1","status":"PAID"}`,
		"yookassa":     `{"event":"payment.succeeded","object":{"id":"1","status":"succeeded","metadata":{"order_id":"ORD1"}}}`,
	}
	for _, name := range paygate.DefaultRegistry().Names() {
		payload, ok := forged[name]
		if !ok {
			t.Errorf("no forged callback for %s; add one", name)
			continue
		}
		t.Run(name, func(t *testing.T) {
			fakeAPI(t, map[string]string{
				"/oauth2/token":             `{"access_token":"t","expires_in":3600}`,
				"/connect/token":            `{"access_token":"t","expires_in":3600}`,
				"/verify-webhook-signature": `{"verification_status":"FAILURE"}`,
			})
			g := testGateway(t, name)
			for _, headers := range [][]string{
				nil,
				{ // plausible but wrong signatures
					"Stripe-Signature", "t=1,v1=00", "X-Webhook-Signature", "t=1,v0=00",
					"X-Paystack-Signature", "00", "X-Razorpay-Signature", "00",
					"X-Callback-Token", "wrong", "Verif-Hash", "wrong",
					"X-Anet-Signature", "sha512=00", "Paypal-Transmission-Id", "1",
				},
				{"Verif-Hash", "0123456789abcdef"}, // the API must still confirm
			} {
				if res, err := hook(g, payload, headers...); err == nil {
					t.Fatalf("accepted: %+v", res)
				}
			}
		})
	}
}

// TestCallbackCannotNameAnotherOrder replays a genuine payment for ORD1 with
// a callback claiming it was for ORD2. The provider's answer must win.
func TestCallbackCannotNameAnotherOrder(t *testing.T) {
	for _, tc := range []struct{ name, path, reply, payload, txn string }{
		{"coingate", "/v2/orders/7", `{"id":7,"status":"paid","order_id":"ORD1"}`, "id=7&order_id=ORD2&status=paid", "7"},
		{"fedapay", "/v1/transactions/7", `{"v1/transaction":{"id":7,"status":"approved","custom_metadata":{"order_id":"ORD1"}}}`, "id=7&order_id=ORD2&status=approved", "7"},
		{"flutterwave", "/transactions/7/verify", `{"status":"success","data":{"status":"successful","tx_ref":"ORD1"}}`, "transaction_id=7&tx_ref=ORD2&status=successful", "7"},
		{"iyzipay", "/checkoutform/auth/ecom/detail", `{"status":"success","paymentStatus":"SUCCESS","basketId":"ORD1","paymentId":"9","itemTransactions":[{"paymentTransactionId":"7"}]}`, "token=t&order_id=ORD2", "7"},
		{"toyyibpay", "getBillTransactions", `[{"billpaymentStatus":"3","billExternalReferenceNo":"ORD1"},{"billpaymentStatus":"1","billExternalReferenceNo":"ORD1"}]`, "billcode=7&order_id=ORD2", "7"},
		{"benefit", "/payments/pay_7", `{"id":"pay_7","status":"Captured","reference":"ORD1"}`, `{"type":"payment_captured","data":{"id":"pay_7","reference":"ORD2"}}`, "pay_7"},
		{"paytab", "payment/query", `{"cart_id":"ORD1","tran_type":"Sale","payment_result":{"response_status":"A"}}`, `{"tran_ref":"7","cart_id":"ORD2"}`, "7"},
		{"mercado", "/v1/payments/12345678901", `{"id":12345678901,"status":"approved","external_reference":"ORD1"}`, `{"type":"payment","data":{"id":12345678901}}`, "12345678901"},
		{"yookassa", "/v3/payments/7", `{"id":"7","status":"succeeded","metadata":{"order_id":"ORD1"}}`, `{"event":"payment.succeeded","object":{"id":"7","metadata":{"order_id":"ORD2"}}}`, "7"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fakeAPI(t, map[string]string{tc.path: tc.reply})
			res, err := hook(testGateway(t, tc.name), tc.payload)
			wantResult(t, res, err, "ORD1", paygate.StatusSucceeded, tc.txn)
		})
	}
}

// TestCheckoutAmounts pins the unit each provider expects, as sent on the
// wire.
func TestCheckoutAmounts(t *testing.T) {
	for _, tc := range []struct {
		name, amount, currency, reply string
		read                          func(a *api) any
		want                          string
	}{
		{"midtrans", "150000", "IDR", `{"redirect_url":"https://x"}`, func(a *api) any {
			return a.lastJSON()["transaction_details"].(map[string]any)["gross_amount"]
		}, "150000"},
		{"fedapay", "2000", "XOF", `{"v1/transaction":{"id":1,"payment_url":"https://x"}}`, func(a *api) any { return a.lastJSON()["amount"] }, "2000"},
		{"cinetpay", "500", "XOF", `{"data":{"payment_url":"https://x"}}`, func(a *api) any { return a.lastJSON()["amount"] }, "500"},
		{"cinetpay", "35", "USD", `{"data":{"payment_url":"https://x"}}`, func(a *api) any { return a.lastJSON()["amount"] }, "35"},
		{"benefit", "1.234", "BHD", `{"_links":{"redirect":{"href":"https://x"}}}`, func(a *api) any { return a.lastJSON()["amount"] }, "1234"},
		{"paytr", "14.45", "TRY", `{"status":"success","link":"https://x"}`, func(a *api) any { return a.lastForm().Get("price") }, "1445"},
		{"mollie", "1000", "JPY", `{"_links":{"checkout":{"href":"https://x"}}}`, func(a *api) any { return a.lastJSON()["amount"].(map[string]any)["value"] }, "1000"},
		{"razorpay", "499.99", "INR", `{"short_url":"https://x"}`, func(a *api) any { return a.lastJSON()["amount"] }, "49999"},
		{"stripe", "10", "BRL", `{"url":"https://x"}`, func(a *api) any { return a.lastForm().Get("line_items[0][price_data][unit_amount]") }, "1000"},
		{"stripe", "1.234", "KWD", `{"url":"https://x"}`, func(a *api) any { return a.lastForm().Get("line_items[0][price_data][unit_amount]") }, "1230"},
		{"stripe", "5", "UGX", `{"url":"https://x"}`, func(a *api) any { return a.lastForm().Get("line_items[0][price_data][unit_amount]") }, "500"},
		{"flutterwave", "49.5", "NGN", `{"status":"success","data":{"link":"https://x"}}`, func(a *api) any { return a.lastJSON()["amount"] }, "49.5"},
		{"xendit", "25", "USD", `{"invoice_url":"https://x"}`, func(a *api) any { return a.lastJSON()["currency"] }, "USD"},
	} {
		t.Run(tc.name+"_"+tc.currency, func(t *testing.T) {
			a := fakeAPI(t, map[string]string{"POST ": tc.reply})
			u, err := testGateway(t, tc.name).CreateCheckout(context.Background(), testOrder(tc.amount, tc.currency))
			if err != nil || u != "https://x" {
				t.Fatalf("url %q, err %v", u, err)
			}
			got := tc.read(a)
			if n, ok := got.(json.Number); ok {
				got = n.String()
			}
			if got != tc.want {
				t.Fatalf("sent %v, want %s", got, tc.want)
			}
		})
	}
	if _, err := testGateway(t, "cinetpay").CreateCheckout(context.Background(), testOrder("49.99", "USD")); err == nil {
		t.Fatal("cinetpay accepted an amount it cannot charge")
	}
}

// TestFormCheckouts covers providers that only take a browser POST.
func TestFormCheckouts(t *testing.T) {
	for name, action := range map[string]string{
		"payfast":      "https://sandbox.payfast.co.za/eng/process",
		"payhere":      "https://sandbox.payhere.lk/pay/checkout",
		"authorizenet": "https://test.authorize.net/payment/payment",
		"paytm":        "https://securestage.paytmpayments.com/theia/api/v1/showPaymentPage",
	} {
		t.Run(name, func(t *testing.T) {
			fakeAPI(t, map[string]string{
				"request.api":         "\xEF\xBB\xBF" + `{"token":"tok","messages":{"resultCode":"Ok"}}`,
				"initiateTransaction": `{"body":{"txnToken":"tok","resultInfo":{"resultStatus":"S"}}}`,
			})
			o := testOrder("10", "ZAR")
			o.Description = `"><script>alert(1)</script>`
			u, err := testGateway(t, name).CreateCheckout(context.Background(), o)
			if err != nil {
				t.Fatal(err)
			}
			page, isForm, err := paygate.CheckoutPage(u)
			if err != nil || !isForm || !strings.Contains(string(page), action) {
				t.Fatalf("page %q, form %v, err %v", page, isForm, err)
			}
			if strings.Contains(string(page), "<script>alert") {
				t.Fatal("order text not escaped")
			}
		})
	}
}

func TestPaypalFlow(t *testing.T) {
	const approved = `{"event_type":"CHECKOUT.ORDER.APPROVED", "resource":{"id":"PP1","status":"APPROVED","purchase_units":[{"custom_id":"ORD1"}]}}`
	a := fakeAPI(t, map[string]string{
		"/oauth2/token":             `{"access_token":"t","expires_in":3600}`,
		"/verify-webhook-signature": `{"verification_status":"SUCCESS"}`,
		"/orders/PP1/capture":       `{"id":"PP1","status":"COMPLETED","purchase_units":[{"reference_id":"ORD1","payments":{"captures":[{"id":"CAP1","status":"COMPLETED"}]}}]}`,
	})
	g := testGateway(t, "paypal")
	res, err := hook(g, approved, "Paypal-Transmission-Id", "1")
	wantResult(t, res, err, "ORD1", paygate.StatusSucceeded, "CAP1")

	// The event must reach PayPal as an object, byte for byte.
	verified := false
	for _, r := range a.requests {
		if strings.Contains(r.line, "verify-webhook-signature") {
			verified = strings.Contains(r.body, `"webhook_event":`+approved+"}") && json.Valid([]byte(r.body))
		}
	}
	if !verified {
		t.Fatal("event was not passed through unchanged")
	}

	// Approval alone is not payment.
	delete(a.handlers, "/orders/PP1/capture")
	if res, err := hook(g, approved, "Paypal-Transmission-Id", "1"); err == nil {
		t.Fatalf("uncaptured order reported as %s", res.PaymentStatus)
	}

	res, err = hook(g, `{"event_type":"PAYMENT.CAPTURE.REFUNDED","resource":{"id":"R1","custom_id":"ORD1","status":"COMPLETED"}}`, "Paypal-Transmission-Id", "1")
	wantResult(t, res, err, "ORD1", paygate.StatusRefunded, "R1")

	o := testOrder("10", "USD")
	if g.Refund(context.Background(), o, decimal.Zero) == nil {
		t.Fatal("refund without a capture id accepted")
	}
	a.handlers["/captures/CAP1/refund"] = `{"status":"COMPLETED"}`
	o.TransactionID = "CAP1"
	if err := g.Refund(context.Background(), o, decimal.NewFromInt(4)); err != nil {
		t.Fatal(err)
	}
}

func TestRazorpayWebhook(t *testing.T) {
	g := testGateway(t, "razorpay")
	sign := func(p string) string { return hex.EncodeToString(hmacSHA256("0123456789abcdef", p)) }
	fakeAPI(t, map[string]string{"/orders/order_1": `{"receipt":"ORD1"}`})
	for _, tc := range []struct{ payload, status string }{
		{`{"event":"payment_link.paid","payload":{"payment_link":{"entity":{"reference_id":"ORD1"}},"payment":{"entity":{"id":"pay_1","notes":[]}}}}`, paygate.StatusSucceeded},
		{`{"event":"payment.captured","payload":{"payment":{"entity":{"id":"pay_1","status":"captured","order_id":"order_1","notes":[]}}}}`, paygate.StatusSucceeded},
		{`{"event":"payment.failed","payload":{"payment":{"entity":{"id":"pay_1","notes":{"order_id":"ORD1"}}}}}`, paygate.StatusFailed},
		// A partial refund leaves the payment "captured".
		{`{"event":"refund.processed","payload":{"payment":{"entity":{"id":"pay_1","status":"captured","notes":{"order_id":"ORD1"}}}}}`, paygate.StatusRefunded},
	} {
		res, err := hook(g, tc.payload, "X-Razorpay-Signature", sign(tc.payload))
		wantResult(t, res, err, "ORD1", tc.status, "pay_1")
	}
	other := `{"event":"payment.captured","payload":{"payment":{"entity":{"id":"pay_2"}}}}`
	if _, err := hook(g, other, "X-Razorpay-Signature", sign(other)); !errors.Is(err, paygate.ErrIgnored) {
		t.Fatalf("payment without an order: %v", err)
	}
}

func TestStripeEvents(t *testing.T) {
	g := testGateway(t, "stripe")
	send := func(payload string) (paygate.OrderResult, error) {
		ts := decimal.NewFromInt(time.Now().Unix()).String()
		sig := hex.EncodeToString(hmacSHA256("0123456789abcdef", ts+"."+payload))
		// The first v1 belongs to a secret that is being rolled out.
		return hook(g, payload, "Stripe-Signature", "t="+ts+",v1=00,v1="+sig)
	}
	for _, tc := range []struct{ payload, status, txn string }{
		{`{"type":"checkout.session.completed","data":{"object":{"client_reference_id":"ORD1","payment_status":"unpaid","payment_intent":"pi_1"}}}`, paygate.StatusPending, "pi_1"},
		{`{"type":"checkout.session.async_payment_succeeded","data":{"object":{"client_reference_id":"ORD1","payment_intent":"pi_1"}}}`, paygate.StatusSucceeded, "pi_1"},
		{`{"type":"payment_intent.succeeded","data":{"object":{"id":"pi_1","object":"payment_intent","metadata":{"order_id":"ORD1"}}}}`, paygate.StatusSucceeded, "pi_1"},
		{`{"type":"refund.updated","data":{"object":{"status":"failed","payment_intent":"pi_1","metadata":{"order_id":"ORD1"}}}}`, paygate.StatusPending, "pi_1"},
	} {
		res, err := send(tc.payload)
		wantResult(t, res, err, "ORD1", tc.status, tc.txn)
	}
	if _, err := send(`{"type":"customer.created","data":{"object":{"id":"cus_1"}}}`); !errors.Is(err, paygate.ErrIgnored) {
		t.Fatalf("unrelated event: %v", err)
	}
}

func TestSignedCallbacks(t *testing.T) {
	const key = "0123456789abcdef"

	t.Run("cashfree", func(t *testing.T) {
		p := `{"type":"PAYMENT_LINK_EVENT","data":{"link_id":"ORD1","link_status":"PAID","order":{"order_id":"CFPay_1"}}}`
		sig := base64.StdEncoding.EncodeToString(hmacSHA256(key, "1700"+p))
		res, err := hook(testGateway(t, "cashfree"), p, "X-Webhook-Signature", sig, "X-Webhook-Timestamp", "1700")
		wantResult(t, res, err, "ORD1", paygate.StatusSucceeded, "CFPay_1")
	})
	t.Run("paytr", func(t *testing.T) {
		sig := base64.StdEncoding.EncodeToString(hmacSHA256(key, "ORD1"+"77"+key+"success"+"1445"))
		p := url.Values{"callback_id": {"ORD1"}, "merchant_oid": {"77"}, "status": {"success"}, "total_amount": {"1445"}, "hash": {sig}}
		res, err := hook(testGateway(t, "paytr"), p.Encode())
		wantResult(t, res, err, "ORD1", paygate.StatusSucceeded, "77")
	})
	t.Run("ozow", func(t *testing.T) {
		p := url.Values{"SiteCode": {"S"}, "TransactionId": {"7"}, "TransactionReference": {"ORD1"}, "Amount": {"10.00"},
			"Status": {"Complete"}, "CurrencyCode": {"ZAR"}, "IsTest": {"false"}}
		p.Set("Hash", ozowResponseHash(p, key))
		res, err := hook(testGateway(t, "ozow"), p.Encode())
		wantResult(t, res, err, "ORD1", paygate.StatusSucceeded, "7")
		p.Set("Amount", "1.00")
		if _, err := hook(testGateway(t, "ozow"), p.Encode()); err == nil {
			t.Fatal("changed amount accepted")
		}
	})
	t.Run("easebuzz", func(t *testing.T) {
		p := url.Values{"txnid": {"ORD1"}, "easepay_id": {"7"}, "status": {"success"}, "amount": {"10.0"}, "udf1": {"a"}, "udf2": {"b"}}
		p.Set("hash", easebuzzResponseHash(key, key, p))
		res, err := hook(testGateway(t, "easebuzz"), p.Encode())
		wantResult(t, res, err, "ORD1", paygate.StatusSucceeded, "7")
	})
	t.Run("payfast", func(t *testing.T) {
		// Empty fields are part of the signature of a notification.
		params := "m_payment_id=ORD1&pf_payment_id=7&payment_status=COMPLETE&item_name=Pro+plan%7E&name_last=&merchant_id=" + key
		p := params + "&signature=" + payfastSignature(params, key)
		a := fakeAPI(t, map[string]string{"/eng/query/validate": "VALID"})
		res, err := hook(testGateway(t, "payfast"), p)
		wantResult(t, res, err, "ORD1", paygate.StatusSucceeded, "7")
		if a.last().body != params {
			t.Fatalf("validated %q", a.last().body)
		}
		a.handlers["/eng/query/validate"] = "INVALID"
		if _, err := hook(testGateway(t, "payfast"), p); err == nil {
			t.Fatal("accepted although PayFast denied it")
		}
	})
	t.Run("midtrans_challenge", func(t *testing.T) {
		n := midtransNotification{TransactionStatus: "capture", FraudStatus: "challenge"}
		if n.status() != paygate.StatusPending {
			t.Fatal("payment under review counted as paid")
		}
	})
	t.Run("paystack_secret_key", func(t *testing.T) {
		g := testGateway(t, "paystack", "webhook_hash", "something else")
		p := []byte(`{"event":"refund.processed","data":{"id":7,"transaction_reference":"ORD1"}}`)
		res, err := hook(g, string(p), "X-Paystack-Signature", hmacSHA512Hex(key, p))
		wantResult(t, res, err, "ORD1", paygate.StatusRefunded, "7")
	})
	t.Run("authorizenet_upper_case", func(t *testing.T) {
		p := []byte(`{"eventType":"net.authorize.payment.authcapture.created","payload":{"id":"7","invoiceNumber":"ORD1"}}`)
		res, err := hook(testGateway(t, "authorizenet"), string(p), "X-ANET-Signature", "sha512="+strings.ToUpper(hmacSHA512Hex(key, p)))
		wantResult(t, res, err, "ORD1", paygate.StatusSucceeded, "7")
	})
}

func TestAamarpayVerifiesWithAPI(t *testing.T) {
	a := fakeAPI(t, map[string]string{"trxcheck/request.php": `{"pg_txnid":"AAM1","mer_txnid":"ORD1","pay_status":"Failed"}`})
	g := testGateway(t, "aamarpay")
	res, err := hook(g, "mer_txnid=ORD1&pay_status=Successful")
	wantResult(t, res, err, "ORD1", paygate.StatusFailed, "AAM1")
	a.handlers["trxcheck/request.php"] = `{"pg_txnid":"AAM1","mer_txnid":"ORD1","pay_status":"Successful"}`
	res, err = hook(g, "mer_txnid=ORD1")
	wantResult(t, res, err, "ORD1", paygate.StatusSucceeded, "AAM1")
}

func TestKhaltiBindsPaymentToOrder(t *testing.T) {
	a := fakeAPI(t, map[string]string{
		"/epayment/initiate/": `{"payment_url":"https://x"}`,
		"/epayment/lookup/":   `{"status":"Completed","transaction_id":"T1","total_amount":10000}`,
		"/refund/":            `{}`,
	})
	g := testGateway(t, "khalti")
	signedID := func(id, amount string) string {
		o := testOrder(amount, "NPR")
		o.OrderID = id
		if _, err := g.CreateCheckout(context.Background(), o); err != nil {
			t.Fatal(err)
		}
		return a.lastJSON()["purchase_order_id"].(string)
	}
	cheap, expensive := signedID("ORD~1", "100"), signedID("ORD2", "5000")
	res, err := hook(g, url.Values{"pidx": {"p"}, "purchase_order_id": {cheap}}.Encode())
	wantResult(t, res, err, "ORD~1", paygate.StatusSucceeded, "T1")
	if _, err := hook(g, url.Values{"pidx": {"p"}, "purchase_order_id": {expensive}}.Encode()); err == nil {
		t.Fatal("a 100 rupee payment settled a 5000 rupee order")
	}

	o := testOrder("100", "NPR")
	o.TransactionID = "T1"
	if err := g.Refund(context.Background(), o, decimal.Zero); err != nil {
		t.Fatal(err)
	}
	if want := "/api/merchant-transaction/T1/refund/"; !strings.HasSuffix(a.last().line, want) {
		t.Fatalf("refund sent to %s", a.last().line)
	}
}

func TestPaiementproToken(t *testing.T) {
	a := fakeAPI(t, map[string]string{"curl-init.php": `{"success":true,"url":"https://x"}`})
	g := testGateway(t, "paiementpro")
	if _, err := g.CreateCheckout(context.Background(), testOrder("500", "XOF")); err != nil {
		t.Fatal(err)
	}
	req := a.lastJSON()
	notify, _ := url.Parse(req["notificationURL"].(string))
	if strings.Contains(req["returnURL"].(string), "paygate_token") {
		t.Fatal("the customer can see the token")
	}
	res, err := hook(g, "responsecode=0&referenceNumber=R1", paygate.QueryHeader, notify.RawQuery)
	wantResult(t, res, err, "ORD1", paygate.StatusSucceeded, "R1")
	forged := strings.Replace(notify.RawQuery, "ORD1", "ORD2", 1)
	if _, err := hook(g, "responsecode=0", paygate.QueryHeader, forged); err == nil {
		t.Fatal("token accepted for another order")
	}
}

func TestIyzipayAuthorization(t *testing.T) {
	a := fakeAPI(t, map[string]string{"POST ": `{"status":"success","paymentPageUrl":"https://x"}`})
	if _, err := testGateway(t, "iyzipay").CreateCheckout(context.Background(), testOrder("10.50", "TRY")); err != nil {
		t.Fatal(err)
	}
	r := a.last()
	raw, _ := base64.StdEncoding.DecodeString(strings.TrimPrefix(r.header.Get("Authorization"), "IYZWSv2 "))
	const key = "0123456789abcdef"
	rnd := r.header.Get("x-iyzi-rnd")
	want := "apiKey:" + key + "&randomKey:" + rnd + "&signature:" +
		hex.EncodeToString(hmacSHA256(key, rnd+"/payment/iyzipos/checkoutform/initialize/auth/ecom"+r.body))
	if string(raw) != want {
		t.Fatalf("authorization %q, want %q", raw, want)
	}
}

func TestCoinbaseSandboxRequest(t *testing.T) {
	a := fakeAPI(t, map[string]string{"POST ": `{"url":"https://x"}`})
	g := testGateway(t, "coinbase", "mode", "sandbox", "api_secret", base64.StdEncoding.EncodeToString(make([]byte, 32)))
	if _, err := g.CreateCheckout(context.Background(), testOrder("10", "USDC")); err != nil {
		t.Fatal(err)
	}
	r := a.last()
	claims, _ := base64.RawURLEncoding.DecodeString(strings.Split(r.header.Get("Authorization"), ".")[1])
	if !strings.Contains(string(claims), `"uri":"POST business.coinbase.com/sandbox/api/v1/checkouts"`) {
		t.Fatalf("claims %s", claims)
	}
	if k := r.header.Get("X-Idempotency-Key"); len(k) != 36 || k[14] != '4' {
		t.Fatalf("idempotency key %q is not a v4 UUID", k)
	}
}

func TestErrorsDoNotLeakURLs(t *testing.T) {
	SetHTTPClient(&http.Client{Transport: failingTransport{}})
	t.Cleanup(func() { SetHTTPClient(nil) })
	_, err := hook(testGateway(t, "aamarpay"), "mer_txnid=ORD1")
	if err == nil || strings.Contains(err.Error(), "0123456789abcdef") {
		t.Fatalf("err = %v", err)
	}
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("cause lost: %v", err)
	}
}

func hmacSHA512Hex(key string, data []byte) string {
	mac := hmac.New(sha512.New, []byte(key))
	mac.Write(data)
	return hex.EncodeToString(mac.Sum(nil))
}

type failingTransport struct{}

func (failingTransport) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, context.DeadlineExceeded
}

func TestClip(t *testing.T) {
	if got := clip("aé", 2); got != "a" {
		t.Fatalf("clip split a character: %q", got)
	}
	if clip("abc", 3) != "abc" || clip("", 0) != "" {
		t.Fatal("clip changed a short string")
	}
}
