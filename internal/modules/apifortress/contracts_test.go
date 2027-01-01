package apifortress

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

const testSpec = `
openapi: 3.0.3
info: {title: shop, version: "1"}
servers: [{url: "https://shop.example/v1"}]
paths:
  /orders:
    get:
      parameters:
        - {name: limit, in: query, schema: {type: integer, minimum: 1, maximum: 100}}
        - {name: state, in: query, required: true, schema: {type: string, enum: [open, closed]}}
      responses: {200: {description: ok}}
    post:
      requestBody:
        required: true
        content:
          application/json:
            schema: {$ref: "#/components/schemas/Order"}
      responses: {201: {description: created}}
  /orders/{id}:
    parameters:
      - {name: id, in: path, required: true, schema: {type: integer}}
    get:
      parameters:
        - {name: X-Tenant, in: header, required: true, schema: {type: string, pattern: "^[a-z]+$"}}
      responses: {200: {description: ok}}
  /orders/latest:
    get: {responses: {200: {description: ok}}}
components:
  schemas:
    Order:
      type: object
      additionalProperties: false
      required: [id, sku, quantity]
      properties:
        id: {type: integer, readOnly: true}
        sku: {type: string, minLength: 3, maxLength: 12}
        quantity: {type: integer, minimum: 1, maximum: 10}
        note: {type: string, nullable: true}
        tags: {type: array, maxItems: 2, uniqueItems: true, items: {type: string}}
`

func writeFile(t *testing.T, name, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func contractFortress(t *testing.T, settings map[string]interface{}) (*Fortress, *capPipeline) {
	t.Helper()
	cp := newCapPipeline()
	cfg := core.DefaultConfig()
	cfg.Modules[ModuleName] = core.ModuleConfig{Enabled: true, Settings: settings}
	f := New()
	if err := f.Start(context.Background(), nil, cp.AlertPipeline, cfg); err != nil {
		t.Fatalf("start: %v", err)
	}
	t.Cleanup(func() { _ = f.Stop() })
	return f, cp
}

func apiEvent(details map[string]interface{}) *core.SecurityEvent {
	ev := core.NewSecurityEvent("gateway", "http_request", core.SeverityInfo, "request")
	ev.SourceIP = "192.0.2.10"
	ev.RequestID = "r-1"
	for k, v := range details {
		ev.Details[k] = v
	}
	return ev
}

func (cp *capPipeline) ofType(alertType string) []*core.Alert {
	cp.mu.Lock()
	defer cp.mu.Unlock()
	var out []*core.Alert
	for _, a := range cp.alerts {
		if a.Type == alertType {
			out = append(out, a)
		}
	}
	return out
}

func post(body string) map[string]interface{} {
	return map[string]interface{}{"method": "POST", "path": "/v1/orders", "content_type": "application/json", "body": body}
}

func get(path string) map[string]interface{} {
	return map[string]interface{}{"method": "GET", "path": path}
}

func TestSchemaEnforcement(t *testing.T) {
	spec := writeFile(t, "api.yaml", testSpec)
	tenant := func(path, value string) map[string]interface{} {
		d := get(path)
		d["headers"] = "X-Tenant: " + value
		return d
	}
	fromDoor := func(rule string) map[string]interface{} {
		details := post(`{"sku":"abc-1","quantity":"REDACTED"}`)
		details[core.WebDoorMark], details[core.WebDoorFound] = "reported", []core.WebFinding{{Rule: rule}}
		return details
	}
	cases := []struct {
		name    string
		details map[string]interface{}
		want    string // substring of the violation; empty means no alert
	}{
		{"valid body", post(`{"sku":"abc-1","quantity":2,"note":null,"tags":["a","b"]}`), ""},
		{"missing required", post(`{"sku":"abc-1"}`), "body.quantity: is required"},
		{"extra property", post(`{"sku":"abc-1","quantity":1,"role":"admin"}`), "body.role: is not a declared property"},
		{"wrong type", post(`{"sku":"abc-1","quantity":"2"}`), "body.quantity: wrong type"},
		{"fraction for integer", post(`{"sku":"abc-1","quantity":1.5}`), "body.quantity: wrong type"},
		{"over maximum", post(`{"sku":"abc-1","quantity":11}`), "above the maximum"},
		{"huge exponent", post(`{"sku":"abc-1","quantity":1e999999999}`), "body.quantity"},
		{"short string", post(`{"sku":"a","quantity":1}`), "shorter than minLength"},
		{"repeated item", post(`{"sku":"abc-1","quantity":1,"tags":["a","a"]}`), "repeats an item"},
		{"repeated key", post(`{"sku":"abc-1","quantity":1,"quantity":2}`), "repeats an object key"},
		{"trailing data", post(`{"sku":"abc-1","quantity":1} {}`), "not one valid JSON"},
		{"empty required body", post(""), "body: is required"},
		{"undeclared content type", map[string]interface{}{"method": "POST", "path": "/v1/orders", "content_type": "text/xml", "body": "<a/>"}, "content type is not declared"},
		{"valid query", get("/v1/orders?state=open&limit=5"), ""},
		{"query out of range", get("/v1/orders?state=open&limit=500"), "query limit: is above the maximum"},
		{"query wrong type", get("/v1/orders?state=open&limit=ten"), "query limit: wrong type"},
		{"query enum", get("/v1/orders?state=deleted"), "query state: is not one of"},
		{"query required", get("/v1/orders"), "query state: is required"},
		{"query repeated", get("/v1/orders?state=open&state=closed"), "is repeated"},
		{"literal route wins", get("/v1/orders/latest"), ""},
		{"path type", tenant("/v1/orders/abc", "acme"), "path id: wrong type"},
		{"header pattern", tenant("/v1/orders/7", "ACME"), "header X-Tenant: does not match"},
		{"header missing", map[string]interface{}{"method": "GET", "path": "/v1/orders/7", "headers": "Accept: */*"}, "header X-Tenant: is required"},
		{"headers not supplied", get("/v1/orders/7"), ""},
		{"body not supplied", map[string]interface{}{"method": "POST", "path": "/v1/orders"}, ""},
		{"truncated body", map[string]interface{}{"method": "POST", "path": "/v1/orders", "body": `{"sku":`, "body_truncated": true}, ""},
		{"undeclared route", get("/v1/admin/export?key=s3cret"), "route is not declared"},
		{"encoded slash is not a segment", tenant("/v1/orders%2F7", "acme"), "route is not declared"},
		{"undeclared method", map[string]interface{}{"method": "DELETE", "path": "/v1/orders"}, "method is not declared"},
		{"a value that the door hid", fromDoor("sqli_union"), ""},
		{"found at the door", fromDoor("schema_violation"), "body.quantity: wrong type"},
		{"preflight", map[string]interface{}{"method": "OPTIONS", "path": "/v1/orders"}, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f, cp := contractFortress(t, map[string]interface{}{"openapi_spec": spec})
			if err := f.HandleEvent(apiEvent(tc.details)); err != nil {
				t.Fatal(err)
			}
			alerts := cp.ofType("schema_violation")
			if tc.want == "" {
				if len(alerts) != 0 {
					t.Fatalf("unexpected violation: %s", alerts[0].Description)
				}
				return
			}
			if len(alerts) != 1 || !strings.Contains(alerts[0].Description, tc.want) {
				t.Fatalf("want one violation containing %q, got %v", tc.want, descriptions(alerts))
			}
			if strings.Contains(alerts[0].Description, "s3cret") {
				t.Fatal("query value leaked into the alert")
			}
		})
	}
}

func descriptions(alerts []*core.Alert) []string {
	out := []string{}
	for _, a := range alerts {
		out = append(out, a.Description)
	}
	return out
}

func TestSchemaUncheckedIsNotAPass(t *testing.T) {
	f, cp := contractFortress(t, map[string]interface{}{"openapi_spec": writeFile(t, "api.yaml", testSpec)})
	_ = f.HandleEvent(apiEvent(map[string]interface{}{"method": "POST", "path": "/v1/orders"}))
	stats := f.VerificationStats()
	if stats.SchemaChecked != 1 || stats.SchemaUnchecked != 1 || stats.SchemaViolations != 0 || len(cp.ofType("schema_violation")) != 0 {
		t.Fatalf("stats = %+v", stats)
	}
}

func TestSchemaUndeclaredRoutesCanBeIgnored(t *testing.T) {
	f, cp := contractFortress(t, map[string]interface{}{
		"openapi_spec": writeFile(t, "api.yaml", testSpec), "openapi_report_undeclared": false,
	})
	_ = f.HandleEvent(apiEvent(get("/static/app.js")))
	if len(cp.ofType("schema_violation")) != 0 || f.VerificationStats().SchemaUnchecked != 1 {
		t.Fatal("undeclared route should be counted as unchecked, not reported")
	}
}

func TestContractsOffByDefault(t *testing.T) {
	f, cp := contractFortress(t, map[string]interface{}{})
	_ = f.HandleEvent(apiEvent(map[string]interface{}{"method": "GET", "path": "/anything", "authorization": "Bearer eyJhbGciOiJub25lIn0.e30."}))
	if len(cp.ofType("schema_violation"))+len(cp.ofType("jwt_signature_invalid")) != 0 || f.VerificationStats() != (VerificationStats{}) {
		t.Fatal("unconfigured checks must do nothing")
	}
}

func TestContractsFailClosedOnBadConfiguration(t *testing.T) {
	bad := map[string]map[string]interface{}{
		"missing spec":      {"openapi_spec": filepath.Join(t.TempDir(), "none.yaml")},
		"swagger 2":         {"openapi_spec": writeFile(t, "a.yaml", "swagger: '2.0'\npaths: {/a: {}}")},
		"remote ref":        {"openapi_spec": writeFile(t, "b.yaml", "openapi: 3.0.0\npaths: {/a: {post: {requestBody: {content: {application/json: {schema: {$ref: 'https://x.example/s.json'}}}}}}}")},
		"jwt without keys":  {"jwt": map[string]interface{}{}},
		"empty key set":     {"jwt": map[string]interface{}{"jwks_file": writeFile(t, "k.json", `{"keys":[]}`)}},
		"short secret":      {"jwt": map[string]interface{}{"jwks_file": writeFile(t, "s.json", `{"keys":[{"kty":"oct","k":"c2hvcnQ"}]}`)}},
		"wrong option type": {"openapi_report_undeclared": "yes"},
	}
	for name, settings := range bad {
		t.Run(name, func(t *testing.T) {
			cfg := core.DefaultConfig()
			cfg.Modules[ModuleName] = core.ModuleConfig{Enabled: true, Settings: settings}
			if err := New().Start(context.Background(), nil, newCapPipeline().AlertPipeline, cfg); err == nil {
				t.Fatal("module started with a configuration it cannot enforce")
			}
		})
	}
}

// ─── JWT ─────────────────────────────────────────────────────────────────────

func enc(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func signToken(t *testing.T, header, claims map[string]interface{}, sign func([]byte) []byte) string {
	t.Helper()
	h, _ := json.Marshal(header)
	c, _ := json.Marshal(claims)
	signed := enc(h) + "." + enc(c)
	return signed + "." + enc(sign([]byte(signed)))
}

type testKeys struct {
	rsa    *rsa.PrivateKey
	ec     *ecdsa.PrivateKey
	ed     ed25519.PrivateKey
	secret []byte
	jwks   string
}

func newTestKeys(t *testing.T) testKeys {
	t.Helper()
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	edPub, edKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	secret := make([]byte, 32)
	_, _ = rand.Read(secret)
	point, err := ecKey.PublicKey.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	set := map[string]interface{}{"keys": []map[string]string{
		{"kty": "RSA", "kid": "rsa", "n": enc(rsaKey.N.Bytes()), "e": enc(big.NewInt(int64(rsaKey.E)).Bytes())},
		{"kty": "EC", "kid": "ec", "crv": "P-256", "x": enc(point[1:33]), "y": enc(point[33:])},
		{"kty": "OKP", "kid": "ed", "crv": "Ed25519", "x": enc(edPub)},
		{"kty": "oct", "kid": "hs", "k": enc(secret)},
	}}
	data, _ := json.Marshal(set)
	return testKeys{rsaKey, ecKey, edKey, secret, writeFile(t, "jwks.json", string(data))}
}

func (k testKeys) rs256(t *testing.T) func([]byte) []byte {
	return func(signed []byte) []byte {
		sum := sha256.Sum256(signed)
		sig, err := rsa.SignPKCS1v15(rand.Reader, k.rsa, crypto.SHA256, sum[:])
		if err != nil {
			t.Fatal(err)
		}
		return sig
	}
}

func hs256(secret []byte) func([]byte) []byte {
	return func(signed []byte) []byte {
		mac := hmac.New(sha256.New, secret)
		mac.Write(signed)
		return mac.Sum(nil)
	}
}

func goodClaims() map[string]interface{} {
	return map[string]interface{}{"sub": "user-private-7", "iss": "https://issuer.example", "aud": []string{"shop", "other"}, "exp": time.Now().Add(time.Hour).Unix()}
}

func with(claims map[string]interface{}, key string, value interface{}) map[string]interface{} {
	if value == nil {
		delete(claims, key)
	} else {
		claims[key] = value
	}
	return claims
}

func TestJWTVerification(t *testing.T) {
	keys := newTestKeys(t)
	rs := map[string]interface{}{"alg": "RS256", "kid": "rsa"}
	es := func(signed []byte) []byte {
		sum := sha256.Sum256(signed)
		r, s, err := ecdsa.Sign(rand.Reader, keys.ec, sum[:])
		if err != nil {
			t.Fatal(err)
		}
		out := make([]byte, 64)
		r.FillBytes(out[:32])
		s.FillBytes(out[32:])
		return out
	}
	eddsa := func(signed []byte) []byte { return ed25519.Sign(keys.ed, signed) }
	valid := signToken(t, rs, goodClaims(), keys.rs256(t))
	tampered := func() string {
		parts := strings.Split(valid, ".")
		claims := with(goodClaims(), "sub", "someone-else")
		c, _ := json.Marshal(claims)
		return parts[0] + "." + enc(c) + "." + parts[2]
	}()

	cases := []struct {
		name, token, alertType, reason string
	}{
		{"rs256", valid, "", ""},
		{"es256", signToken(t, map[string]interface{}{"alg": "ES256", "kid": "ec"}, goodClaims(), es), "", ""},
		{"eddsa", signToken(t, map[string]interface{}{"alg": "EdDSA", "kid": "ed"}, goodClaims(), eddsa), "", ""},
		{"hs256", signToken(t, map[string]interface{}{"alg": "HS256", "kid": "hs"}, goodClaims(), hs256(keys.secret)), "", ""},
		{"tampered claims", tampered, "jwt_signature_invalid", "does not verify"},
		{"unsigned", signToken(t, map[string]interface{}{"alg": "none"}, goodClaims(), func([]byte) []byte { return nil }), "jwt_signature_invalid", "unsigned"},
		{"public key used as hmac secret", signToken(t, map[string]interface{}{"alg": "HS256", "kid": "rsa"}, goodClaims(), hs256(keys.rsa.N.Bytes())), "jwt_signature_invalid", "does not verify"},
		{"unknown key id", signToken(t, map[string]interface{}{"alg": "RS256", "kid": "stolen"}, goodClaims(), keys.rs256(t)), "jwt_signature_invalid", "no trusted key"},
		{"critical header", signToken(t, map[string]interface{}{"alg": "RS256", "kid": "rsa", "crit": []string{"b64"}}, goodClaims(), keys.rs256(t)), "jwt_signature_invalid", "critical header"},
		{"expired", signToken(t, rs, with(goodClaims(), "exp", time.Now().Add(-time.Hour).Unix()), keys.rs256(t)), "jwt_claims_invalid", "expired"},
		{"no expiry", signToken(t, rs, with(goodClaims(), "exp", nil), keys.rs256(t)), "jwt_claims_invalid", "no expiry"},
		{"not yet valid", signToken(t, rs, with(goodClaims(), "nbf", time.Now().Add(time.Hour).Unix()), keys.rs256(t)), "jwt_claims_invalid", "not valid yet"},
		{"wrong issuer", signToken(t, rs, with(goodClaims(), "iss", "https://evil.example"), keys.rs256(t)), "jwt_claims_invalid", "issuer"},
		{"wrong audience", signToken(t, rs, with(goodClaims(), "aud", "billing"), keys.rs256(t)), "jwt_claims_invalid", "audience"},
	}
	settings := map[string]interface{}{"jwt": map[string]interface{}{
		"jwks_file": keys.jwks, "issuer": "https://issuer.example", "audience": "shop",
	}}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f, cp := contractFortress(t, settings)
			_ = f.HandleEvent(apiEvent(map[string]interface{}{"method": "GET", "path": "/v1/orders?t=1", "headers": "Authorization: Bearer " + tc.token}))
			got := append(cp.ofType("jwt_signature_invalid"), cp.ofType("jwt_claims_invalid")...)
			if tc.alertType == "" {
				if len(got) != 0 || f.VerificationStats().TokensVerified != 1 {
					t.Fatalf("want verified, got %v %+v", descriptions(got), f.VerificationStats())
				}
				return
			}
			if len(got) != 1 || got[0].Type != tc.alertType || !strings.Contains(got[0].Description, tc.reason) {
				t.Fatalf("want %s %q, got %v", tc.alertType, tc.reason, descriptions(got))
			}
			for _, secret := range []string{tc.token, "user-private-7", "someone-else"} {
				if strings.Contains(got[0].Title+got[0].Description, secret) {
					t.Fatal("token or claim value leaked into the alert")
				}
			}
		})
	}
}

func TestJWTOpaqueTokenIsUnchecked(t *testing.T) {
	keys := newTestKeys(t)
	f, cp := contractFortress(t, map[string]interface{}{"jwt": map[string]interface{}{"jwks_file": keys.jwks}})
	_ = f.HandleEvent(apiEvent(map[string]interface{}{"method": "GET", "path": "/a", "authorization": "Bearer [REDACTED]"}))
	if f.VerificationStats().TokensUnchecked != 1 || len(cp.ofType("jwt_signature_invalid")) != 0 {
		t.Fatalf("stats = %+v", f.VerificationStats())
	}
}
