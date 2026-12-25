package api

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/1sec-project/1sec/internal/core"
)

// A web page may point its own domain at 127.0.0.1. Without keys the API must
// not answer it, and must still answer every local way of writing the address.
func TestOpenReadAnswersOnlyLocalNames(t *testing.T) {
	e := testEngine()
	e.Config.Server.APIKeys, e.Config.Server.ReadOnlyKeys = nil, nil
	e.Config.Server.CORSOrigins = []string{"https://panel.example.org"}
	s := newTestServer(e)
	get := func(host, key string) int {
		r := httptest.NewRequest(http.MethodGet, "/api/v1/status", nil)
		r.RemoteAddr, r.Host = "127.0.0.1:4000", host
		if key != "" {
			r.Header.Set("Authorization", "Bearer "+key)
		}
		w := httptest.NewRecorder()
		s.server.Handler.ServeHTTP(w, r)
		return w.Code
	}
	for _, host := range []string{"127.0.0.1:1780", "localhost:1780", "LOCALHOST", "[::1]:1780", "192.168.1.5:1780", "my-pc:1780", "nas.local", "panel.example.org"} {
		if code := get(host, ""); code != http.StatusOK {
			t.Errorf("%s: %d", host, code)
		}
	}
	for _, host := range []string{"attacker.example", "attacker.example:1780", "localhost.attacker.example", "127.0.0.1.attacker.example"} {
		if code := get(host, ""); code != http.StatusForbidden {
			t.Errorf("%s: %d", host, code)
		}
	}
	e.Config.Server.ReadOnlyKeys = []string{"read"}
	if code := get("engine.example.org", "read"); code != http.StatusOK {
		t.Errorf("a request with a key depends on the name: %d", code)
	}
}

func TestEventsWithoutAnIDGetDifferentIDs(t *testing.T) {
	e := testEngine()
	e.Config.Bus.Port, e.Config.Bus.DataDir = -1, t.TempDir()
	bus, err := core.NewEventBus(&e.Config.Bus, e.Logger)
	if err != nil {
		t.Fatal(err)
	}
	defer bus.Close()
	e.Bus = bus
	s := newTestServer(e)
	seen := map[string]bool{}
	for range 50 {
		w := httptest.NewRecorder()
		s.server.Handler.ServeHTTP(w, authedReq(httptest.NewRequest(http.MethodPost, "/api/v1/events", strings.NewReader(`{"type":"login"}`))))
		seen[w.Body.String()] = true
	}
	if len(seen) != 50 {
		t.Fatalf("50 events got %d IDs", len(seen))
	}
}

func TestEmptyAlertIDIsRefused(t *testing.T) {
	s := newTestServer(testEngine())
	for _, method := range []string{http.MethodGet, http.MethodDelete, http.MethodPatch} {
		w := httptest.NewRecorder()
		s.server.Handler.ServeHTTP(w, authedReq(httptest.NewRequest(method, "/api/v1/alerts/", nil)))
		if w.Code != http.StatusBadRequest {
			t.Errorf("%s without an ID: %d", method, w.Code)
		}
	}
}
