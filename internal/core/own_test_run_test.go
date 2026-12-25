package core

import "testing"

func TestOwnTestRun(t *testing.T) {
	for _, tc := range []struct {
		name, source, host, agent, forwarded string
		want                                 bool
	}{
		{"load test", "10.8.0.7", "staging.shop.example", "k6/1.0", "", true},
		{"scanner", "192.168.4.2", "portal-qa.example.org", "ZAP/2.16", "", true},
		{"from outside", "198.51.100.7", "staging.shop.example", "k6/1.0", "", false},
		{"live system", "10.8.0.7", "shop.example", "k6/1.0", "", false},
		{"dev ending", "10.8.0.7", "shop.dev", "k6/1.0", "", false},
		{"a browser", "10.8.0.7", "staging.shop.example", "Mozilla/5.0", "", false},
		{"behind a proxy", "10.8.0.7", "staging.shop.example", "k6/1.0", "203.0.113.5", false},
	} {
		e := NewSecurityEvent("test", "http_request", SeverityInfo, "")
		e.SourceIP, e.UserAgent = tc.source, tc.agent
		e.Details["headers"] = map[string]any{"host": tc.host, "x-forwarded-for": tc.forwarded}
		if got := OwnTestRun(e); got != tc.want {
			t.Errorf("%s: %v", tc.name, got)
		}
	}
}
