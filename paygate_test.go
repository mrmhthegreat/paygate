package paygate

import (
	"context"
	"encoding/base64"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/shopspring/decimal"
)

type fake struct {
	settings map[string]string
	result   OrderResult
	err      error
	payload  string
	headers  http.Header
}

func (f *fake) Name() string { return "fake" }
func (f *fake) Fields() []Field {
	return []Field{{Name: "secret", Required: true}, {Name: "mode"}, {Name: "extra"}}
}
func (f *fake) CreateCheckout(context.Context, Order) (string, error) { return "https://x", nil }
func (f *fake) HandleWebhook(_ context.Context, p []byte, h http.Header) (OrderResult, error) {
	f.payload, f.headers = string(p), h
	return f.result, f.err
}
func (f *fake) Refund(context.Context, Order, decimal.Decimal) error { return ErrRefundNotSupported }
func (f *fake) WebhookChallenge() ([]byte, bool)                     { return []byte(`{"Key":"k"}`), true }

func TestNew(t *testing.T) {
	RegisterFactory("fake", func(s map[string]string) PaymentGateway { return &fake{settings: s} })

	if _, err := New("nope", nil); !errors.Is(err, ErrUnknownGateway) {
		t.Fatalf("unknown gateway: %v", err)
	}
	if _, err := New("fake", map[string]string{"secret": " "}); !errors.Is(err, ErrMissingSettings) || !strings.Contains(err.Error(), "secret") {
		t.Fatalf("missing setting: %v", err)
	}
	g, err := New("fake", map[string]string{"secret": " s\n", "mode": "Production"})
	if err != nil {
		t.Fatal(err)
	}
	if s := g.(*fake).settings; s["secret"] != "s" || s["mode"] != "live" {
		t.Fatalf("settings not cleaned: %q", s)
	}
	if _, err := New("fake", map[string]string{"secret": "s", "mode": "liev"}); err == nil {
		t.Fatal("misspelt mode accepted")
	}

	t.Setenv("PAYGATE_FAKE_SECRET", "from-env")
	if s := SettingsFromEnv("fake"); s["secret"] != "from-env" || len(s) != 1 {
		t.Fatalf("env settings = %v", s)
	}
}

func TestMoney(t *testing.T) {
	for _, tc := range []struct {
		amount, currency string
		minor            int64
		text             string
	}{
		{"12.34", "USD", 1234, "12.34"},
		{"1000", "jpy", 1000, "1000"},
		{"5000", "XOF", 5000, "5000"},
		{"1.234", "KWD", 1234, "1.234"},
		{"0.29", "EUR", 29, "0.29"}, // 28 when truncated through a float
		{"90071992547409.93", "USD", 9007199254740993, "90071992547409.93"},
	} {
		d := decimal.RequireFromString(tc.amount)
		if got := MinorUnits(d, tc.currency); got != tc.minor {
			t.Errorf("MinorUnits(%s %s) = %d, want %d", tc.amount, tc.currency, got, tc.minor)
		}
		if got := FormatAmount(d, tc.currency); got != tc.text {
			t.Errorf("FormatAmount(%s %s) = %s, want %s", tc.amount, tc.currency, got, tc.text)
		}
	}
}

func TestCanTransition(t *testing.T) {
	for _, tc := range []struct {
		from, to string
		want     bool
	}{
		{"", StatusPending, true},
		{StatusPending, StatusSucceeded, true},
		{StatusFailed, StatusSucceeded, true},
		{StatusFailed, StatusPending, false},
		{StatusSucceeded, StatusPending, false},
		{StatusSucceeded, StatusFailed, false},
		{StatusSucceeded, StatusSucceeded, false},
		{StatusSucceeded, StatusRefunded, true},
		{StatusRefunded, StatusSucceeded, false},
	} {
		if got := CanTransition(tc.from, tc.to); got != tc.want {
			t.Errorf("CanTransition(%q, %q) = %v", tc.from, tc.to, got)
		}
	}
}

func serve(h http.Handler, method, target, body string, header ...string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, target, strings.NewReader(body))
	for i := 0; i+1 < len(header); i += 2 {
		r.Header.Set(header[i], header[i+1])
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func TestWebhookHandler(t *testing.T) {
	g := &fake{result: OrderResult{OrderID: "1", PaymentStatus: StatusSucceeded}}
	var stored []string
	var storeErr error
	h := Handler(g, func(_ context.Context, name string, r OrderResult) error {
		stored = append(stored, name+":"+r.OrderID)
		return storeErr
	})

	// The query header cannot be injected by the caller.
	w := serve(h, "POST", "/hook?a=b", "raw \n body", QueryHeader, "forged=1")
	if w.Code != 200 || w.Body.String() != "OK" || len(stored) != 1 || stored[0] != "fake:1" {
		t.Fatalf("success: %d %q %v", w.Code, w.Body, stored)
	}
	if g.payload != "raw \n body" || g.headers.Get(QueryHeader) != "a=b" {
		t.Fatalf("payload %q, query %q", g.payload, g.headers.Get(QueryHeader))
	}

	if serve(h, "GET", "/hook?tap_id=x", ""); g.payload != "tap_id=x" {
		t.Fatalf("GET payload = %q", g.payload)
	}
	if w := serve(h, "GET", "/hook", ""); w.Body.String() != `{"Key":"k"}` {
		t.Fatalf("challenge = %q", w.Body)
	}

	h.ReturnURL = func(r OrderResult) string { return "/orders/" + r.OrderID }
	if w := serve(h, "POST", "/hook", "x", "Accept", "text/html,*/*"); w.Code != 303 || w.Header().Get("Location") != "/orders/1" {
		t.Fatalf("browser: %d %q", w.Code, w.Header())
	}
	if w := serve(h, "POST", "/hook", "x", "Accept", "*/*"); w.Code != 200 {
		t.Fatalf("server call redirected: %d", w.Code)
	}

	storeErr = errors.New("db down")
	if w := serve(h, "POST", "/hook", "x"); w.Code != 500 || strings.Contains(w.Body.String(), "db down") {
		t.Fatalf("store error: %d %q", w.Code, w.Body)
	}

	n := len(stored)
	g.err = errors.New("signature mismatch: details")
	if w := serve(h, "POST", "/hook", "x"); w.Code != 400 || strings.Contains(w.Body.String(), "details") {
		t.Fatalf("bad signature: %d %q", w.Code, w.Body)
	}
	g.err = ErrIgnored
	if w := serve(h, "POST", "/hook", "x"); w.Code != 200 {
		t.Fatalf("ignored event: %d", w.Code)
	}
	h.MaxBody = 3
	if w := serve(h, "POST", "/hook", "four"); w.Code != 413 {
		t.Fatalf("large body: %d", w.Code)
	}
	if len(stored) != n {
		t.Fatal("OnResult called for a rejected or ignored event")
	}
}

func TestRedirect(t *testing.T) {
	r := httptest.NewRequest("GET", "/", nil)
	w := httptest.NewRecorder()
	Redirect(w, r, "https://pay.example/x")
	if w.Code != 303 || w.Header().Get("Location") != "https://pay.example/x" {
		t.Fatalf("plain URL: %d", w.Code)
	}
	w = httptest.NewRecorder()
	Redirect(w, r, htmlDataURL+base64.StdEncoding.EncodeToString([]byte("<form>")))
	if w.Code != 200 || w.Body.String() != "<form>" || !strings.HasPrefix(w.Header().Get("Content-Type"), "text/html") {
		t.Fatalf("form: %d %q", w.Code, w.Body)
	}
}
