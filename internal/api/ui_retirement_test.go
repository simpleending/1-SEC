package api

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestEmbeddedBrowserRetiredWithoutOpeningAPIs(t *testing.T) {
	e := testEngineWithAuth("write-fixture")
	e.Config.Server.ReadOnlyKeys = []string{"read-fixture"}
	h := NewServer(e).server.Handler
	for _, p := range []string{"/ui", "/ui/", "/ui/app.js", "/ui/style.css", "/ui/config", "/ui/api/v1/config"} {
		for _, key := range []string{"", "read-fixture", "write-fixture"} {
			for _, method := range []string{"GET", "HEAD"} {
				r := httptest.NewRequest(method, p, nil)
				if key != "" {
					r.Header.Set("Authorization", "Bearer "+key)
				}
				w := httptest.NewRecorder()
				h.ServeHTTP(w, r)
				if w.Code != 401 && w.Code != 403 && w.Code != 404 && w.Code != 410 {
					t.Fatalf("%s %s: %d", method, p, w.Code)
				}
				if strings.Contains(w.Body.String(), "<script") || w.Header().Get("Location") != "" {
					t.Fatal("removed route returned shell or redirect")
				}
			}
		}
	}
	for _, p := range []string{"/api/v1/status", "/api/v1/ui-access"} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, p, nil))
		if w.Code != 401 {
			t.Fatalf("unauthenticated %s: %d", p, w.Code)
		}
	}
}
