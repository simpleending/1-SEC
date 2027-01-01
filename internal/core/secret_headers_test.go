package core

import "testing"

func TestSecretHeaders(t *testing.T) {
	for name, want := range map[string]bool{
		"Authorization": true, "Proxy-Authorization": true, "Cookie": true, "Set-Cookie": true, "X-Api-Key": true, "Apikey": true, "Api-Key": true, "X-Auth-Token": true, "X-Session-Token": true, "X-User-Token": true,
		"X-Csrf-Token": true, "X-XSRF-TOKEN": true, "X-Goog-Api-Key": true, "Ocp-Apim-Subscription-Key": true, "Private-Token": true, "X-Vault-Token": true, "X-Amz-Security-Token": true, "X-Functions-Key": true,
		"X-Session-Id": true, "Cf-Access-Jwt-Assertion": true, "Cf-Access-Client-Secret": true, "X-Forwarded-Access-Token": true, "X-Password": true, "Sec-WebSocket-Protocol": true,
		"User-Agent": false, "Referer": false, "Accept": false, "X-Forwarded-For": false, "Content-Type": false, "Origin": false, "Host": false, "Idempotency-Key": false, "Sec-Websocket-Key": false, "X-Request-Id": false, "Author": false, "X-Opinion": false, "Keep-Alive": false,
	} {
		if SecretHeader(name) != want {
			t.Errorf("%s: %v", name, !want)
		}
	}
}
