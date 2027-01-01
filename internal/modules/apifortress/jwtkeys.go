package apifortress

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"regexp"
	"strings"

	"github.com/1sec-project/1sec/internal/core"
)

// The kid of a token only names a key. Programs that look it up in a folder, a
// database or a shell run what stands in it.
var keyNameTrick = regexp.MustCompile("(?i)\\.\\.[\\\\/]|^/(?:dev|proc|etc|sys|tmp|var|usr|home)/|['\"]\\s*(?:or|and)\\b[^=]{0,60}=|['\"]\\s*(?:--|#|;)|\\bunion\\s+(?:all\\s+)?select\\b|\\|\\s*\\w|`|\\$\\(|;\\s*(?:id|ls|cat|curl|wget|sh|bash|nc|ping|sleep)\\b|[\\x00\\r\\n]")

type tokenHeader struct {
	Alg string          `json:"alg"`
	Typ string          `json:"typ"`
	Kid any             `json:"kid"`
	JWK json.RawMessage `json:"jwk"`
	X5C json.RawMessage `json:"x5c"`
}

// foreignKeys finds tokens that bring their own key, or that name one in a way
// that opens another file or a database.
func foreignKeys(token, header, claims string) (findings []JWTFinding) {
	parts := strings.Split(token, ".")
	if len(token) <= core.ShortText && len(parts) == 3 {
		decode := func(given, part string) string {
			if given == "" {
				plain, _ := base64.RawURLEncoding.DecodeString(strings.TrimRight(part, "="))
				return string(plain)
			}
			return given
		}
		header, claims = decode(header, parts[0]), decode(claims, parts[1])
	}
	var h tokenHeader
	if len(header) > core.ShortText || json.Unmarshal([]byte(header), &h) != nil {
		return nil
	}
	add := func(severity core.Severity, title, text, kind string) {
		findings = append(findings, JWTFinding{Title: title, Description: text, Severity: severity, AlertType: kind})
	}
	if given(h.JWK) && !(strings.EqualFold(h.Typ, "dpop+jwt") && proofOfKey(claims)) {
		add(core.SeverityHigh, "JWT Brings Its Own Key",
			"The token carries the key that it should be checked with. A server that uses it accepts tokens that anybody wrote. Use only keys from your own list.", "jwt_key_injection")
	}
	if given(h.X5C) {
		add(core.SeverityLow, "JWT Brings Its Own Certificate",
			"The token carries a certificate chain. That is safe only if the server checks the chain against a root that it already trusts.", "jwt_key_injection")
	}
	if kid, _ := h.Kid.(string); keyNameTrick.MatchString(kid) {
		add(core.SeverityHigh, "Attack Text In The Key Name Of A JWT",
			"The kid of the token is no name of a key, but a file path, a piece of a database question or a command. Look keys up in a fixed list.", "jwt_key_injection")
	}
	if len(parts) == 3 && strings.HasPrefix(strings.ToUpper(h.Alg), "ES") && zeroSignature(parts[2]) {
		add(core.SeverityCritical, "JWT Signature Of Zeros",
			"The ECDSA signature holds a zero. Java versions before the April 2022 updates accepted it for every text (CVE-2022-21449). Update Java and end sessions that began with such a token.", "jwt_empty_signature")
	}
	return findings
}

func given(raw json.RawMessage) bool { return len(raw) > 0 && string(raw) != "null" }

// proofOfKey recognizes the claims of a DPoP proof (RFC 9449), which names one
// request. A program that sent an access token this way would name a person.
func proofOfKey(claims string) bool {
	var c map[string]any
	if json.Unmarshal([]byte(claims), &c) != nil {
		return false
	}
	for _, name := range []string{"sub", "scope", "scopes", "role", "roles", "email", "username", "permissions", "groups"} {
		if _, ok := c[name]; ok {
			return false
		}
	}
	method, _ := c["htm"].(string)
	target, _ := c["htu"].(string)
	return method != "" && target != ""
}

func zeroSignature(part string) bool {
	sig, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(part, "="))
	if err != nil || len(sig) == 0 {
		return false
	}
	if bytes.Equal(sig, []byte{0x30, 6, 2, 1, 0, 2, 1, 0}) {
		return true
	}
	half := len(sig) / 2
	zeros := func(b []byte) bool { return len(bytes.Trim(b, "\x00")) == 0 }
	return len(sig) >= 64 && len(sig)%2 == 0 && (zeros(sig[:half]) || zeros(sig[half:]))
}
