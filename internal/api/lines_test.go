package api

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestLogLinesOverHTTP(t *testing.T) {
	s := operatorServer(t)
	s.engine.Config.Server.ReadOnlyKeys = []string{"only-read"}
	withEventStore(t, s)
	line := "<38>Jan  1 10:00:00 web1 sshd[77]: Failed password for bob from 198.51.100.9 port 4000 ssh2"
	for role, want := range map[string]int{"viewer": 403, "analyst": 403, "integration": 202} {
		if w := operatorRequest(s, "POST", linesPath, operatorKey(t, s, role, role), line); w.Code != want {
			t.Errorf("%s: %d %s", role, w.Code, w.Body)
		}
	}
	for key, want := range map[string]int{"": 401, "only-read": 403, "test-key": 202} {
		if w := operatorRequest(s, "POST", linesPath, key, line); w.Code != want {
			t.Errorf("key %q: %d %s", key, w.Code, w.Body)
		}
	}
	if w := operatorRequest(s, "GET", "/api/v1/events?user=bob&type=auth_failure", "test-key", ""); w.Code != 200 || !strings.Contains(w.Body.String(), `"total":2`) {
		t.Fatal(w.Code, w.Body)
	}
	for name, c := range map[string]struct {
		method, query, body string
		want                int
	}{
		"read":       {"GET", "", "", 405},
		"format":     {"POST", "?format=xml", "x", 400},
		"many lines": {"POST", "", strings.Repeat("x\n", 5001), 413},
		"large":      {"POST", "", strings.Repeat("x", 1<<20+1), 413},
		"empty":      {"POST", "", "", 202},
		"cloud":      {"POST", "?format=json", `{"eventName":"StopLogging","eventSource":"cloudtrail.amazonaws.com"}`, 202},
	} {
		if w := operatorRequest(s, c.method, linesPath+c.query, "test-key", c.body); w.Code != c.want {
			t.Errorf("%s: %d %s", name, w.Code, w.Body)
		}
	}
	packed := authedReq(httptest.NewRequest(http.MethodPost, linesPath, strings.NewReader("x")))
	packed.Header.Set("Content-Encoding", "gzip")
	w := httptest.NewRecorder()
	if s.server.Handler.ServeHTTP(w, packed); w.Code != 415 {
		t.Error(w.Code)
	}
	s.engine.Config.Sensors.RequireSensorIngest = true
	if w := operatorRequest(s, "POST", linesPath, "test-key", line); w.Code != 403 {
		t.Error("lines passed although only sensors may send", w.Code)
	}
	s.engine.Config.Sensors.RequireSensorIngest = false
	_ = s.engine.Bus.Close()
	if w := operatorRequest(s, "POST", linesPath, "test-key", line); w.Code != 503 || !strings.Contains(w.Body.String(), fmt.Sprint("first ", 0)) {
		t.Error(w.Code, w.Body)
	}
}
