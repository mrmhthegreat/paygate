package gateways

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/shopspring/decimal"

	"github.com/mrmhthegreat/paygate"
)

// --- key parsing -----------------------------------------------------------

func TestCoinbaseSignerParsesPEMAndBase64(t *testing.T) {
	// EC P-256 key, SEC1 PEM ("EC PRIVATE KEY").
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalECPrivateKey(ecKey)
	if err != nil {
		t.Fatal(err)
	}
	sec1PEM := string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}))
	s, err := newCoinbaseSigner(sec1PEM)
	if err != nil {
		t.Fatalf("SEC1 PEM: %v", err)
	}
	if s.alg != "ES256" {
		t.Fatalf("alg = %q want ES256", s.alg)
	}

	// PKCS#8 PEM.
	pk8, err := x509.MarshalPKCS8PrivateKey(ecKey)
	if err != nil {
		t.Fatal(err)
	}
	pk8PEM := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pk8}))
	s, err = newCoinbaseSigner(pk8PEM)
	if err != nil {
		t.Fatalf("PKCS8 PEM: %v", err)
	}
	if s.alg != "ES256" {
		t.Fatalf("alg = %q want ES256", s.alg)
	}

	// Ed25519 64-byte base64 key.
	_, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	b64 := base64.StdEncoding.EncodeToString(edPriv)
	s, err = newCoinbaseSigner(b64)
	if err != nil {
		t.Fatalf("base64 ed25519: %v", err)
	}
	if s.alg != "EdDSA" {
		t.Fatalf("alg = %q want EdDSA", s.alg)
	}

	// Garbage must fail.
	if _, err := newCoinbaseSigner("not-a-key"); err == nil {
		t.Fatal("garbage secret accepted")
	}
	if _, err := newCoinbaseSigner(""); err == nil {
		t.Fatal("empty secret accepted")
	}
}

// --- JWT ---------------------------------------------------------------------

func TestCoinbaseJWTStructureAndSignature(t *testing.T) {
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, _ := x509.MarshalECPrivateKey(ecKey)
	pemText := string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}))

	g := NewCoinbase(map[string]string{
		"api_key":    "organizations/org-1/apiKeys/key-1",
		"api_secret": pemText,
	}).(*CoinbaseGateway)

	token, err := g.buildCoinbaseJWT("POST", "business.coinbase.com", "/api/v1/checkouts")
	if err != nil {
		t.Fatalf("buildCoinbaseJWT: %v", err)
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		t.Fatalf("token has %d parts, want 3", len(parts))
	}

	var header struct {
		Typ   string `json:"typ"`
		Alg   string `json:"alg"`
		Kid   string `json:"kid"`
		Nonce string `json:"nonce"`
	}
	headerJSON, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(headerJSON, &header); err != nil {
		t.Fatal(err)
	}
	if header.Typ != "JWT" || header.Alg != "ES256" || header.Kid != "organizations/org-1/apiKeys/key-1" {
		t.Fatalf("header = %+v", header)
	}
	if len(header.Nonce) != 16 {
		t.Fatalf("nonce len = %d want 16", len(header.Nonce))
	}

	var claims struct {
		Sub string   `json:"sub"`
		Iss string   `json:"iss"`
		Aud []string `json:"aud"`
		Nbf int64    `json:"nbf"`
		Exp int64    `json:"exp"`
		URI string   `json:"uri"`
	}
	claimsJSON, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(claimsJSON, &claims); err != nil {
		t.Fatal(err)
	}
	if claims.Sub != header.Kid || claims.Iss != "cdp" || len(claims.Aud) != 1 || claims.Aud[0] != "cdp_service" {
		t.Fatalf("claims = %+v", claims)
	}
	if claims.URI != "POST business.coinbase.com/api/v1/checkouts" {
		t.Fatalf("uri = %q", claims.URI)
	}
	if claims.Exp-claims.Nbf != 120 {
		t.Fatalf("exp-nbf = %d want 120", claims.Exp-claims.Nbf)
	}

	// Verify the ES256 signature (r||s, 64 bytes).
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		t.Fatal(err)
	}
	if len(sig) != 64 {
		t.Fatalf("sig len = %d want 64", len(sig))
	}
	r := new(big.Int).SetBytes(sig[:32])
	s2 := new(big.Int).SetBytes(sig[32:])
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if !ecdsa.Verify(&ecKey.PublicKey, digest[:], r, s2) {
		t.Fatal("ES256 signature does not verify")
	}
}

// --- webhook signature --------------------------------------------------------

func coinbaseSignedHeader(payload []byte, secret string, age time.Duration) string {
	ts := strconv.FormatInt(time.Now().Add(-age).Unix(), 10)
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(ts))
	mac.Write([]byte("."))
	mac.Write(payload)
	v0 := hex.EncodeToString(mac.Sum(nil))
	return "t=" + ts + ",v0=" + v0
}

func TestCoinbaseWebhookVerification(t *testing.T) {
	secret := "wbh_secret_1"
	payload := []byte(`{"id":"69163c76","eventType":"checkout.payment.success","status":"COMPLETED","metadata":{"order_id":"ORD-1"}}`)

	// Valid v0 signature.
	h := http.Header{}
	h.Set("X-Webhook-Signature", coinbaseSignedHeader(payload, secret, time.Second))
	if err := verifyCoinbaseWebhookSignature(payload, h.Get("X-Webhook-Signature"), secret, h, 5*time.Minute); err != nil {
		t.Fatalf("valid signature rejected: %v", err)
	}

	// Wrong secret.
	if err := verifyCoinbaseWebhookSignature(payload, h.Get("X-Webhook-Signature"), "other", h, 5*time.Minute); err == nil {
		t.Fatal("wrong secret accepted")
	}

	// Tampered payload.
	if err := verifyCoinbaseWebhookSignature([]byte(`{"tampered":true}`), h.Get("X-Webhook-Signature"), secret, h, 5*time.Minute); err == nil {
		t.Fatal("tampered payload accepted")
	}

	// Expired timestamp.
	h.Set("X-Webhook-Signature", coinbaseSignedHeader(payload, secret, 10*time.Minute))
	if err := verifyCoinbaseWebhookSignature(payload, h.Get("X-Webhook-Signature"), secret, h, 5*time.Minute); err == nil {
		t.Fatal("stale timestamp accepted")
	}

	// v1 with header binding.
	ts := strconv.FormatInt(time.Now().Unix(), 10)
	names := "x-event-id x-event-type"
	hID, hType := "evt-9", "checkout.payment.success"
	mac := hmac.New(sha256.New, []byte(secret))
	signed := ts + "." + names + "." + hID + "." + hType + "." + string(payload)
	mac.Write([]byte(signed))
	v1 := hex.EncodeToString(mac.Sum(nil))
	h2 := http.Header{}
	h2.Set("X-Event-Id", hID)
	h2.Set("X-Event-Type", hType)
	h2.Set("X-Webhook-Signature", "t="+ts+",h="+names+",v1="+v1)
	if err := verifyCoinbaseWebhookSignature(payload, h2.Get("X-Webhook-Signature"), secret, h2, 5*time.Minute); err != nil {
		t.Fatalf("valid v1 signature rejected: %v", err)
	}
	// v1 with wrong header values must fail.
	h3 := http.Header{}
	h3.Set("X-Event-Id", "evt-wrong")
	h3.Set("X-Event-Type", hType)
	h3.Set("X-Webhook-Signature", "t="+ts+",h="+names+",v1="+v1)
	if err := verifyCoinbaseWebhookSignature(payload, h3.Get("X-Webhook-Signature"), secret, h3, 5*time.Minute); err == nil {
		t.Fatal("v1 with wrong header values accepted")
	}

	// Missing header.
	if err := verifyCoinbaseWebhookSignature(payload, "", secret, h, 5*time.Minute); err == nil {
		t.Fatal("missing header accepted")
	}
}

// --- webhook event mapping -----------------------------------------------------

func TestCoinbaseWebhookEventMapping(t *testing.T) {
	secret := "wbh_secret_1"
	g := NewCoinbase(map[string]string{"webhook_secret": secret}).(*CoinbaseGateway)

	cases := []struct {
		eventType string
		status    string
		want      string
	}{
		{"checkout.payment.success", "COMPLETED", paygate.StatusSucceeded},
		{"checkout.payment.failed", "FAILED", paygate.StatusFailed},
		{"checkout.payment.expired", "EXPIRED", paygate.StatusFailed},
		{"checkout.refund.success", "REFUNDED", paygate.StatusRefunded},
		{"checkout.refund.failed", "FAILED", paygate.StatusSucceeded}, // payment stands
		{"", "COMPLETED", paygate.StatusSucceeded},                    // fallback on status
	}
	for _, tc := range cases {
		payload, _ := json.Marshal(map[string]any{
			"id":        "69163c762331ed43dc64a6ef",
			"eventType": tc.eventType,
			"status":    tc.status,
			"metadata":  map[string]string{"order_id": "ORD-77"},
		})
		h := http.Header{}
		h.Set("X-Webhook-Signature", coinbaseSignedHeader(payload, secret, time.Second))
		res, err := g.HandleWebhook(context.Background(), payload, h)
		if err != nil {
			t.Fatalf("%s: %v", tc.eventType, err)
		}
		if res.OrderID != "ORD-77" || res.TransactionID != "69163c762331ed43dc64a6ef" || res.PaymentStatus != tc.want {
			t.Fatalf("%s: result = %+v want status %s", tc.eventType, res, tc.want)
		}
	}

	// Bad signature must be rejected by HandleWebhook too.
	payload, _ := json.Marshal(map[string]string{"eventType": "checkout.payment.success"})
	h := http.Header{}
	h.Set("X-Webhook-Signature", coinbaseSignedHeader(payload, "wrong", time.Second))
	if _, err := g.HandleWebhook(context.Background(), payload, h); err == nil {
		t.Fatal("bad signature accepted")
	}
}

// --- checkout + refund against a fake API ---------------------------------------

func TestCoinbaseCreateCheckoutAndRefund(t *testing.T) {
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, _ := x509.MarshalECPrivateKey(ecKey)
	pemText := string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}))

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Get("Authorization")
		if !strings.HasPrefix(auth, "Bearer ") || len(auth) < 40 {
			w.WriteHeader(401)
			return
		}
		switch r.URL.Path {
		case "/api/v1/checkouts":
			if r.Method != http.MethodPost {
				w.WriteHeader(405)
				return
			}
			if len(r.Header.Get("X-Idempotency-Key")) != 36 {
				t.Errorf("idempotency key = %q", r.Header.Get("X-Idempotency-Key"))
			}
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			if body["amount"] != "12.34" {
				t.Errorf("amount = %v", body["amount"])
			}
			if body["currency"] != "USDC" {
				t.Errorf("currency = %v", body["currency"])
			}
			if body["network"] != "base" {
				t.Errorf("network = %v", body["network"])
			}
			meta, _ := body["metadata"].(map[string]any)
			if meta["order_id"] != "ORD-5" {
				t.Errorf("metadata = %v", body["metadata"])
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":     "69163c762331ed43dc64a6ef",
				"url":    "https://business.coinbase.com/pay/69163c76",
				"status": "ACTIVE",
			})
		case "/api/v1/checkouts/69163c762331ed43dc64a6ef/refund":
			if r.Method != http.MethodPost {
				w.WriteHeader(405)
				return
			}
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			if body["amount"] != "12.34" {
				t.Errorf("refund amount = %v", body["amount"])
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"refund": map[string]any{"id": "ref_1", "status": "PENDING"},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	coinbaseAPIHost = srv.URL
	defer func() { coinbaseAPIHost = "https://business.coinbase.com" }()

	g := NewCoinbase(map[string]string{
		"api_key":    "organizations/org-1/apiKeys/key-1",
		"api_secret": pemText,
	}).(*CoinbaseGateway)

	url, err := g.CreateCheckout(context.Background(), paygate.Order{
		OrderID: "ORD-5", Amount: decimal.RequireFromString("12.34"),
		Currency: "USDC", Description: "Pro Plan",
		RedirectURL: "https://app.example/success",
	})
	if err != nil {
		t.Fatalf("CreateCheckout: %v", err)
	}
	if url != "https://business.coinbase.com/pay/69163c76" {
		t.Fatalf("url = %q", url)
	}

	err = g.Refund(context.Background(), paygate.Order{
		OrderID: "ORD-5", TransactionID: "69163c762331ed43dc64a6ef",
		Amount: decimal.RequireFromString("12.34"), Currency: "USDC",
	}, decimal.RequireFromString("12.34"))
	if err != nil {
		t.Fatalf("Refund: %v", err)
	}

	// Refund without a checkout id must fail.
	if err := g.Refund(context.Background(), paygate.Order{OrderID: "ORD-5"}, decimal.NewFromInt(1)); err == nil {
		t.Fatal("refund without checkout id accepted")
	}

	// Sandbox mode uses the /sandbox path prefix.
	sg := NewCoinbase(map[string]string{
		"api_key": "k", "api_secret": pemText, "mode": "sandbox",
	}).(*CoinbaseGateway)
	sawSandbox := false
	srv2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/sandbox/api/v1/checkouts") {
			sawSandbox = true
			_ = json.NewEncoder(w).Encode(map[string]string{"id": "x", "url": "https://pay.example/x"})
			return
		}
		http.NotFound(w, r)
	}))
	defer srv2.Close()
	coinbaseAPIHost = srv2.URL
	if _, err := sg.CreateCheckout(context.Background(), paygate.Order{
		OrderID: "ORD-6", Amount: decimal.RequireFromString("1.00"), Currency: "USDC",
	}); err != nil {
		t.Fatalf("sandbox CreateCheckout: %v", err)
	}
	if !sawSandbox {
		t.Fatal("sandbox path not used")
	}
}
