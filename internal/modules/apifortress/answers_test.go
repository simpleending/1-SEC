package apifortress

import (
	"encoding/base64"
	"fmt"
	"strings"
	"testing"

	"github.com/1sec-project/1sec/internal/core"
)

func sendAll(t *testing.T, settings map[string]any, events ...*core.SecurityEvent) []*core.Alert {
	t.Helper()
	cp := newCapPipeline()
	cfg := core.DefaultConfig()
	if settings != nil {
		cfg.Modules[ModuleName] = core.ModuleConfig{Enabled: true, Settings: settings}
	}
	f := New()
	if err := f.Start(t.Context(), nil, cp.AlertPipeline, cfg); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.Stop() })
	for _, e := range events {
		if err := f.HandleEvent(e); err != nil {
			t.Fatal(err)
		}
	}
	return cp.GetAlerts(core.SeverityInfo, 10000)
}

func ofType(alerts []*core.Alert, kind string) (out []*core.Alert) {
	for _, a := range alerts {
		if a.Type == kind {
			out = append(out, a)
		}
	}
	return out
}

func answer(path, body string) *core.SecurityEvent {
	e := core.NewSecurityEvent("web", "http_response", core.SeverityInfo, "answer")
	e.SourceIP = "93.184.20.9"
	e.Details["method"], e.Details["path"], e.Details["status_code"], e.Details["response_body"] = "GET", path, 200, body
	return e
}

func TestCardNumbersPassTheirCheckDigit(t *testing.T) {
	// Invented numbers. Those that the makers of cards publish for tests stay quiet.
	for _, number := range []string{"4929117733215562", "5312749066182308", "371945208631744", "6011873409255167", "4929 1177 3321 5562", "5312-7490-6618-2308"} {
		if got := ofType(sendAll(t, nil, answer("/api/orders/7", `{"paid_with":"`+number+`"}`)), "data_exposure"); len(got) != 1 {
			t.Errorf("%s: %d alerts", number, len(got))
		}
	}
	for what, text := range map[string]string{
		"card for tests":    `{"card":"4242 4242 4242 4242"}`,
		"order number":      `{"order":4111111111111112}`,
		"tracking number":   `{"tracking":"5555555555554445"}`,
		"time in nanos":     `{"at":4102444800000000001}`,
		"amex lookalike":    `{"id":378282246310006}`,
		"database id":       `{"id":4929481726354018}`,
		"separated numbers": `{"range":"4111 1111 1111 1112"}`,
		"year list":         `{"years":"2024 2025 2026 2027"}`,
		"zeros":             `{"id":"0000000000000000"}`,
		"masked":            `{"card":"411111******1111"}`,
		"last four":         `{"card":"1111"}`,
	} {
		if got := ofType(sendAll(t, nil, answer("/api/orders/7", text)), "data_exposure"); len(got) != 0 {
			t.Errorf("%s: %s", what, got[0].Description)
		}
	}
}

func people(n int, format string) string {
	var b strings.Builder
	for i := range n {
		fmt.Fprintf(&b, format+",", i)
	}
	return "[" + strings.TrimSuffix(b.String(), ",") + "]"
}

func TestManyAddressesInOneAnswer(t *testing.T) {
	for what, body := range map[string]string{
		"mail":            people(60, `{"email":"person%d@example.com"}`),
		"phone with plus": people(60, `{"tel":"+4930123%05d"}`),
		"phone with dash": people(60, `"212-555-%04d"`),
		"phone in parens": people(60, `"(212) 555-%04d"`),
		"just enough":     people(50, `"p%d@example.org"`),
	} {
		got := ofType(sendAll(t, nil, answer("/api/users", body), answer("/api/users?page=2", body)), "data_exposure")
		if len(got) != 1 || got[0].Severity != core.SeverityMedium {
			t.Errorf("%s: %d alerts", what, len(got))
		}
	}
	for what, body := range map[string]string{
		"a small team":          people(20, `"p%d@example.org"`),
		"one address repeated":  strings.Repeat(`"shop@example.com",`, 200),
		"numbers of orders":     people(200, `{"order":21255500%02d}`),
		"times":                 people(200, `{"at":17356896%02d}`),
		"prices":                people(200, `{"price":"212.55%d"}`),
		"versions":              people(200, `"pkg@1.%d.0"`),
		"image names":           people(200, `"icon%d@2x.png"`),
		"dates":                 people(200, `"2026-12-%02d"`),
		"uuids":                 people(200, `"550e8400-e29b-41d4-a716-44665544%04d"`),
		"ids with plus offsets": people(200, `"2026-12-31T10:00:%02d+0100"`),
	} {
		if got := ofType(sendAll(t, nil, answer("/api/things", body)), "data_exposure"); len(got) != 0 {
			t.Errorf("%s: %s", what, got[0].Description)
		}
	}
}

func token(header, claims string, signature []byte) string {
	e := base64.RawURLEncoding
	return e.EncodeToString([]byte(header)) + "." + e.EncodeToString([]byte(claims)) + "." + e.EncodeToString(signature)
}

func TestTokensThatBringTheirOwnKey(t *testing.T) {
	sign := []byte(strings.Repeat("s", 64))
	claims := `{"sub":"u1","exp":4102444800}`
	send := func(header, claims string, asToken bool) []*core.Alert {
		e := core.NewSecurityEvent("app", "jwt_validation", core.SeverityInfo, "token checked")
		e.SourceIP = "93.184.20.9"
		if asToken {
			e.Details["token"] = token(header, claims, sign)
		} else {
			e.Details["header"], e.Details["claims"] = header, claims
		}
		return ofType(sendAll(t, nil, e), "jwt_key_injection")
	}
	for what, header := range map[string]string{
		"own key":                  `{"alg":"RS256","jwk":{"kty":"RSA","n":"abc","e":"AQAB"}}`,
		"own key, called a proof":  `{"typ":"dpop+jwt","alg":"ES256","jwk":{"kty":"EC"}}`,
		"path to an empty file":    `{"alg":"HS256","kid":"../../../../dev/null"}`,
		"absolute path":            `{"alg":"HS256","kid":"/proc/sys/kernel/randomize_va_space"}`,
		"database text":            `{"alg":"HS256","kid":"x' UNION SELECT 'secret'-- "}`,
		"database text, condition": `{"alg":"HS256","kid":"1' or '1'='1"}`,
		"command":                  `{"alg":"HS256","kid":"key.pem|id"}`,
		"command in a call":        `{"alg":"HS256","kid":"$(curl x.test)"}`,
		"escaped letters":          `{"alg":"HS256","kid":"\u002e\u002e/\u002e\u002e/etc/hostname"}`,
	} {
		for _, asToken := range []bool{true, false} {
			if got := send(header, claims, asToken); len(got) != 1 || got[0].Severity < core.SeverityHigh {
				t.Errorf("%s (token %v): %d alerts", what, asToken, len(got))
			}
		}
	}
	for what, header := range map[string]string{
		"number":      `{"alg":"RS256","kid":"1"}`,
		"uuid":        `{"alg":"RS256","kid":"550e8400-e29b-41d4-a716-446655440000"}`,
		"thumbprint":  `{"alg":"RS256","kid":"NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs"}`,
		"base64":      `{"alg":"RS256","kid":"a3/Fz+1kQ2b="}`,
		"date":        `{"alg":"ES256","kid":"signing-key_2026.12"}`,
		"key service": `{"alg":"RS256","kid":"arn:aws:kms:eu-west-1:111122223333:key/1234abcd"}`,
		"web address": `{"alg":"RS256","kid":"https://login.example.com/keys/7"}`,
		"identity":    `{"alg":"EdDSA","kid":"did:web:example.com#key-1"}`,
		"host name":   `{"alg":"RS256","kid":"CN=Issuer, O=Example; serial 7"}`,
		"apostrophe":  `{"alg":"RS256","kid":"Anna's key or the spare one"}`,
	} {
		if got := send(header, claims, true); len(got) != 0 {
			t.Errorf("%s: %s", what, got[0].Description)
		}
	}
	// A proof that the sender holds a key carries that key. It names a request, never a person.
	if got := send(`{"typ":"dpop+jwt","alg":"ES256","jwk":{"kty":"EC"}}`, `{"jti":"a","htm":"POST","htu":"https://api.example.com/token","iat":1}`, true); len(got) != 0 {
		t.Error("an ordinary proof of possession was reported")
	}
	if got := send(`{"alg":"ES256","x5c":["MIIB"]}`, claims, true); len(got) != 1 || got[0].Severity != core.SeverityLow {
		t.Errorf("certificate chain: %d alerts", len(got))
	}
}

func TestSignatureOfZeros(t *testing.T) {
	check := func(alg string, signature []byte) int {
		e := core.NewSecurityEvent("app", "jwt_validation", core.SeverityInfo, "token checked")
		e.Details["token"], e.Details["algorithm"] = token(`{"alg":"`+alg+`"}`, `{"exp":4102444800}`, signature), alg
		return len(ofType(sendAll(t, nil, e), "jwt_empty_signature"))
	}
	r := []byte(strings.Repeat("r", 32))
	zero := make([]byte, 32)
	for what, s := range map[string][]byte{"both": make([]byte, 64), "first": append(append([]byte{}, zero...), r...), "second": append(append([]byte{}, r...), zero...), "DER": {0x30, 6, 2, 1, 0, 2, 1, 0}} {
		if check("ES256", s) != 1 {
			t.Errorf("%s: silent", what)
		}
	}
	if check("ES256", append(append([]byte{}, r...), r...)) != 0 || check("RS256", make([]byte, 64)) != 0 {
		t.Error("an ordinary signature was reported")
	}
}

func TestMassAssignmentNamesTheRightPoint(t *testing.T) {
	e := core.NewSecurityEvent("web", "api_request", core.SeverityInfo, "request")
	e.Details["method"], e.Details["path"], e.Details["body"] = "POST", "/api/me", `{"role":"admin"}`
	got := ofType(sendAll(t, nil, e), "mass_assignment")
	if len(got) == 0 || !strings.Contains(got[0].Title, "API3:2023") || strings.Contains(got[0].Description, "API6") {
		t.Errorf("%+v", got)
	}
}
