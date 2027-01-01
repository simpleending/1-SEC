package api

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/rs/zerolog"
)

func withEventStore(t *testing.T, s *Server) {
	t.Helper()
	bus, err := core.NewEventBus(&core.BusConfig{Embedded: true, Port: -1, DataDir: t.TempDir()}, zerolog.Nop())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = bus.Close() })
	s.engine.Bus = bus
	e := core.NewSecurityEvent("auth_fortress", "login_failure", core.SeverityLow, "wrong password")
	e.SourceIP = "198.51.100.7"
	e.Details["username"] = "alice"
	if err := bus.PublishEvent(e); err != nil {
		t.Fatal(err)
	}
}

func TestEventSearchRights(t *testing.T) {
	s := operatorServer(t)
	s.engine.Config.Server.ReadOnlyKeys = []string{"only-read"}
	withEventStore(t, s)
	for role, want := range map[string]int{"viewer": 403, "analyst": 200, "responder": 200, "administrator": 200, "integration": 403, "sensor_manager": 403} {
		if w := operatorRequest(s, "GET", "/api/v1/events?user=alice", operatorKey(t, s, role, role), ""); w.Code != want {
			t.Errorf("%s: %d %s", role, w.Code, w.Body)
		}
	}
	for key, want := range map[string]int{"": 401, "only-read": 403, "test-key": 200} {
		w := operatorRequest(s, "GET", "/api/v1/events?user=alice", key, "")
		if w.Code != want || want == 200 && (!strings.Contains(w.Body.String(), `"records":1`) || !strings.Contains(w.Body.String(), "wrong password") || w.Header().Get("Cache-Control") != "no-store") {
			t.Errorf("key %q: %d %s", key, w.Code, w.Body)
		}
	}
	for _, query := range []string{"usr=alice", "limit=5000", "since=soon"} {
		if w := operatorRequest(s, "GET", "/api/v1/events?"+query, "test-key", ""); w.Code != 400 {
			t.Errorf("%s: %d", query, w.Code)
		}
	}
	s.engine.Bus = nil
	if w := operatorRequest(s, "GET", "/api/v1/events", "test-key", ""); w.Code != 503 {
		t.Error(w.Code)
	}
}

// Without any key, everybody on this computer may read alerts. Events say more
// about people, so they need the key of the engine.
func TestEventSearchNeedsAKeyInOpenMode(t *testing.T) {
	e := testEngine()
	e.Config.Server.APIKeys = nil
	s := newTestServer(e)
	withEventStore(t, s)
	for path, want := range map[string]int{"/api/v1/events": 403, "/api/v1/alerts": 200, "/api/v1/alerts?text=abc": 200} {
		r := httptest.NewRequest("GET", path, nil)
		r.RemoteAddr, r.Host = "127.0.0.1:1234", "127.0.0.1:1780"
		w := httptest.NewRecorder()
		s.server.Handler.ServeHTTP(w, r)
		if w.Code != want {
			t.Errorf("%s: %d %s", path, w.Code, w.Body)
		}
	}
}

func TestEventSearchIsAudited(t *testing.T) {
	s := operatorServer(t)
	withEventStore(t, s)
	key := operatorKey(t, s, "anna", "analyst")
	_, records, mu := apiAuditFixture(t, s, true, nil)
	if w := operatorRequest(s, "GET", "/api/v1/events?user=private-name", key, ""); w.Code != 200 {
		t.Fatal(w.Code, w.Body)
	}
	if err := s.engine.Audit.ExportThrough(context.Background(), s.engine.Audit.Status().Records); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	data, _ := json.Marshal(*records)
	if !strings.Contains(string(data), "/api/v1/events") || !strings.Contains(string(data), "anna") || strings.Contains(string(data), "private-name") {
		t.Fatalf("%s", data)
	}
}

func TestAlertSearchKeepsTheOldList(t *testing.T) {
	s := newTestServer(testEngine())
	event := core.NewSecurityEvent("auth_fortress", "brute_force", core.SeverityHigh, "x")
	event.SourceIP = "198.51.100.7"
	s.engine.Pipeline.Process(core.NewAlert(event, "Brute Force", "text"))
	for query, want := range map[string]string{
		"?limit=5":            `"total":1}`,
		"?unknown=1":          `"total":1}`, // older programs may send anything
		"?ip=198.51.100.7":    `"searched":`,
		"?ip=198.51.100.8":    `"alerts":[]`,
		"?ip=somewhere":       "no address",
		"?text=brute&limit=0": "between 1 and",
	} {
		w := httptest.NewRecorder()
		s.server.Handler.ServeHTTP(w, authedReq(httptest.NewRequest("GET", "/api/v1/alerts"+query, nil)))
		if got := strings.Join(strings.Fields(w.Body.String()), ""); !strings.Contains(got, strings.ReplaceAll(want, " ", "")) {
			t.Errorf("%s: %s", query, w.Body)
		}
	}
}
