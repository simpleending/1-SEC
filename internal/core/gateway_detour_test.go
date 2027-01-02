package core

import "testing"

func TestGatewayDetour(t *testing.T) {
	for address, want := range map[string]bool{
		"/vpn/../vpns/cfg/smb.conf": true, "/vpn/..%2fvpns/a": true, "/vpn/%252e%252e/vpns/a": true,
		"/vpn/index.html": false, "/vpns/portal/homepage.html": false, "/docs/../images/a.png": false, "/100%/../vpn/": false,
	} {
		if got := GatewayDetour(address); got != want {
			t.Errorf("%s: %v", address, got)
		}
	}
}
