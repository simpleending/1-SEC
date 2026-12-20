package api

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestDashboardResponsePolicy(t *testing.T) {
	engine := testEngineWithAuth("write-fixture")
	engine.Config.Server.ReadOnlyKeys = []string{"read-fixture"}
	server := NewServer(engine)

	for _, tc := range []struct {
		name, path, key string
		status          int
	}{
		{"shell", "/ui/", "", http.StatusOK},
		{"script", "/ui/app.js", "", http.StatusOK},
		{"stylesheet", "/ui/style.css", "", http.StatusOK},
		{"sign in required", "/api/v1/ui-access", "", http.StatusUnauthorized},
		{"reader", "/api/v1/ui-access", "read-fixture", http.StatusOK},
		{"modules", "/api/v1/modules", "read-fixture", http.StatusOK},
		{"alerts", "/api/v1/alerts", "read-fixture", http.StatusOK},
		{"writer", "/api/v1/ui-access", "write-fixture", http.StatusOK},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodGet, tc.path, nil)
			if tc.key != "" {
				r.Header.Set("Authorization", "Bearer "+tc.key)
			}
			w := httptest.NewRecorder()
			server.server.Handler.ServeHTTP(w, r)
			res := w.Result()
			defer res.Body.Close()
			if res.StatusCode != tc.status {
				t.Fatalf("%s: got %d, want %d", tc.path, res.StatusCode, tc.status)
			}
			for name, want := range map[string]string{
				"Cache-Control":          "no-store",
				"X-Content-Type-Options": "nosniff",
				"Referrer-Policy":        "no-referrer",
				"X-Frame-Options":        "DENY",
			} {
				if got := res.Header.Values(name); len(got) != 1 || got[0] != want {
					t.Errorf("%s: got %q, want %q", name, got, want)
				}
			}
			csp := res.Header.Get("Content-Security-Policy")
			for _, directive := range []string{"default-src 'none'", "frame-ancestors 'none'", "base-uri 'none'", "form-action 'none'"} {
				if !strings.Contains(csp, directive) {
					t.Errorf("missing CSP directive %q", directive)
				}
			}
			if strings.HasPrefix(tc.path, "/ui/") {
				if res.Header.Get("Cross-Origin-Resource-Policy") != "same-origin" {
					t.Error("dashboard assets must remain same-origin")
				}
				for _, directive := range []string{"script-src 'self'", "style-src 'self'", "connect-src 'self'"} {
					if !strings.Contains(csp, directive) {
						t.Errorf("missing UI directive %q", directive)
					}
				}
				for _, permission := range []string{"camera=()", "microphone=()", "geolocation=()", "display-capture=()"} {
					if !strings.Contains(res.Header.Get("Permissions-Policy"), permission) {
						t.Errorf("missing browser policy %q", permission)
					}
				}
			}
		})
	}
}
