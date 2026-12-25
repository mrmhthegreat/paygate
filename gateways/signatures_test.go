package gateways

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"net/http"

	"github.com/mrmhthegreat/paygate"
	"net/url"
	"strings"
	"testing"
)

// Signature-scheme and status-mapping tests for the gateway adapters.
// Each test locks in one gateway's request signing and response-status
// mapping against a canned vendor response.

// --- Midtrans signature --------------------------------------------------

func TestMidtransVerifySignature(t *testing.T) {
	g := NewMidtrans(map[string]string{"server_key": "server-key-1"}).(*MidtransGateway)
	orderID, statusCode, gross := "ORD-77", "200", "15000.00"
	sum := sha512.Sum512([]byte(orderID + statusCode + gross + "server-key-1"))
	sig := hex.EncodeToString(sum[:])

	if !g.midtransVerifySignature(orderID, statusCode, gross, strings.ToUpper(sig)) {
		t.Fatal("valid signature rejected")
	}
	if g.midtransVerifySignature(orderID, statusCode, gross, strings.Repeat("ab", 64)) {
		t.Fatal("wrong signature accepted")
	}
	if g.midtransVerifySignature("", statusCode, gross, sig) {
		t.Fatal("empty order id accepted")
	}
	if g.midtransVerifySignature(orderID, statusCode, "15000.01", sig) {
		t.Fatal("tampered amount accepted")
	}
}

func TestMidtransMapStatus(t *testing.T) {
	cases := map[string]string{
		"capture":          paygate.StatusSucceeded,
		"settlement":       paygate.StatusSucceeded,
		"pending":          paygate.StatusPending,
		"deny":             paygate.StatusFailed,
		"expire":           paygate.StatusFailed,
		"refund":           paygate.StatusRefunded,
		"partial_refund":   paygate.StatusRefunded,
		"chargeback":       paygate.StatusRefunded,
		"anything-at-all ": paygate.StatusPending,
	}
	for in, want := range cases {
		if got := midtransMapStatus(strings.TrimSpace(in)); got != want {
			t.Errorf("midtransMapStatus(%q) = %q, want %q", in, got, want)
		}
	}
}

// --- Paytm callback checksum ----------------------------------------------

const paytmTestKey = "0123456789abcdef"

func paytmTestSign(t *testing.T, params map[string]string) string {
	t.Helper()
	sig, err := paytmSign(paytmJoinParams(params), paytmTestKey)
	if err != nil {
		t.Fatal(err)
	}
	return sig
}

func TestPaytmChecksum(t *testing.T) {
	sig := paytmTestSign(t, map[string]string{"B": "2", "A": "1"})
	if !paytmVerify("1|2", paytmTestKey, sig) {
		t.Fatal("valid checksum rejected")
	}
	for _, bad := range []string{"", "AAAA", sig[:len(sig)-4] + "AAA="} {
		if paytmVerify("1|2", paytmTestKey, bad) {
			t.Fatalf("checksum %q accepted", bad)
		}
	}
	if paytmVerify("1|3", paytmTestKey, sig) || paytmVerify("1|2", "fedcba9876543210", sig) {
		t.Fatal("wrong data or key accepted")
	}
}

func TestPaytmWebhookCallback(t *testing.T) {
	g := NewPaytm(map[string]string{"merchant_key": paytmTestKey}).(*PaytmGateway)
	params := map[string]string{
		"MID":       "MID123",
		"ORDERID":   "ORD-PT-1",
		"TXNID":     "TXN789",
		"STATUS":    "TXN_SUCCESS",
		"TXNAMOUNT": "12.00",
		"RESPMSG":   "Txn Successful",
	}
	form := url.Values{}
	for k, v := range params {
		form.Set(k, v)
	}
	form.Set("CHECKSUMHASH", paytmTestSign(t, params))

	res, err := g.HandleWebhook(context.Background(), []byte(form.Encode()), http.Header{})
	if err != nil {
		t.Fatalf("valid callback rejected: %v", err)
	}
	if res.OrderID != "ORD-PT-1" || res.PaymentStatus != paygate.StatusSucceeded || res.TransactionID != "TXN789" {
		t.Fatalf("unexpected result: %+v", res)
	}

	// Tampered payload must fail the checksum.
	bad := url.Values{}
	for k, v := range params {
		bad.Set(k, v)
	}
	bad.Set("TXNAMOUNT", "1.00")
	bad.Set("CHECKSUMHASH", paytmTestSign(t, params))
	if _, err := g.HandleWebhook(context.Background(), []byte(bad.Encode()), http.Header{}); err == nil {
		t.Fatal("tampered amount accepted")
	}
}

// --- Cashfree link callback signature --------------------------------------

func TestCashfreeVerifySignature(t *testing.T) {
	g := NewCashfree(map[string]string{"app_id": "app", "secret_key": "cf-secret"}).(*CashfreeGateway)
	form := url.Values{}
	form.Set("link_id", "ORD-CF-1")
	form.Set("link_amount", "250.00")
	form.Set("link_status", "PAID")
	form.Set("cf_payment_id", "pay1")

	// ksort + concat key+value, HMAC-SHA256(secret), base64.
	var b strings.Builder
	b.WriteString("cf_payment_idpay1")
	b.WriteString("link_amount250.00")
	b.WriteString("link_idORD-CF-1")
	b.WriteString("link_statusPAID")
	mac := hmac.New(sha256.New, []byte("cf-secret"))
	mac.Write([]byte(b.String()))
	sig := base64.StdEncoding.EncodeToString(mac.Sum(nil))

	if !g.cashfreeVerifySignature(form, sig) {
		t.Fatal("valid signature rejected")
	}
	if g.cashfreeVerifySignature(form, base64.StdEncoding.EncodeToString([]byte("nope"))) {
		t.Fatal("garbage signature accepted")
	}
	if g.cashfreeVerifySignature(form, hex.EncodeToString(hmacSHA256("cf-secret", "x"))) {
		t.Fatal("wrong scheme accepted")
	}
}

// --- PayHere md5sig ---------------------------------------------------------

func TestPayhereWebhook(t *testing.T) {
	g := NewPayhere(map[string]string{
		"merchant_id":     "1229279",
		"merchant_secret": "secret-here",
	}).(*PayhereGateway)

	// md5sig = strtoupper(md5(merchant_id+order_id+payhere_amount+
	//             payhere_currency+status_code+strtoupper(md5(secret)))).
	inner := strings.ToUpper(g.payhereMD5("secret-here"))
	expected := strings.ToUpper(g.payhereMD5(
		"1229279" + "ORD-PH-1" + "100.00" + "LKR" + "2" + inner))

	form := url.Values{}
	form.Set("merchant_id", "1229279")
	form.Set("order_id", "ORD-PH-1")
	form.Set("payhere_amount", "100.00")
	form.Set("payhere_currency", "LKR")
	form.Set("status_code", "2")
	form.Set("status_message", "Successfully completed the transaction")
	form.Set("md5sig", expected)
	form.Set("payment_id", "3123456")

	res, err := g.HandleWebhook(context.Background(), []byte(form.Encode()), http.Header{})
	if err != nil {
		t.Fatalf("valid notification rejected: %v", err)
	}
	if res.OrderID != "ORD-PH-1" || res.PaymentStatus != paygate.StatusSucceeded {
		t.Fatalf("unexpected result: %+v", res)
	}

	// Tampered secret must fail.
	g2 := NewPayhere(map[string]string{
		"merchant_id":     "1229279",
		"merchant_secret": "other",
	}).(*PayhereGateway)
	if _, err := g2.HandleWebhook(context.Background(), []byte(form.Encode()), http.Header{}); err == nil {
		t.Fatal("wrong merchant secret accepted")
	}
}

// --- Paystack webhook HMAC-SHA512 -------------------------------------------

func TestPaystackWebhookEvent(t *testing.T) {
	g := NewPaystack(map[string]string{
		"secret_key":   "sk_test_x",
		"webhook_hash": "wh-1",
	}).(*PaystackGateway)

	payload := []byte(`{"event":"charge.success","data":{"id":104958,"reference":"ORD-PS-1","status":"success"}}`)
	mac := hmac.New(sha512.New, []byte("wh-1"))
	mac.Write(payload)
	sig := hex.EncodeToString(mac.Sum(nil))

	h := http.Header{}
	h.Set("X-Paystack-Signature", sig)
	res, err := g.HandleWebhook(context.Background(), payload, h)
	if err != nil {
		t.Fatalf("valid webhook rejected: %v", err)
	}
	if res.OrderID != "ORD-PS-1" || res.PaymentStatus != paygate.StatusSucceeded || res.TransactionID != "104958" {
		t.Fatalf("unexpected result: %+v", res)
	}

	// Wrong secret.
	h.Set("X-Paystack-Signature", strings.Repeat("cd", 64))
	if _, err := g.HandleWebhook(context.Background(), payload, h); err == nil {
		t.Fatal("wrong signature accepted")
	}

	// Missing header.
	if _, err := g.HandleWebhook(context.Background(), payload, http.Header{}); err == nil {
		t.Fatal("missing header accepted")
	}
}
