package api

import (
	"net/http/httptest"
	"strings"
	"testing"
)

func TestPeople(t *testing.T) {
	handler := newTestServer(testEngineWithAuth("test-key")).server.Handler
	for path, want := range map[string]int{"/api/v1/people": 200, "/api/v1/people?limit=0": 400, "/api/v1/people?limit=x": 400, "/api/v1/people?limit=1001": 400} {
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, authedReq(httptest.NewRequest("GET", path, nil)))
		if w.Code != want || want == 200 && !strings.Contains(w.Body.String(), `"people":[]`) {
			t.Errorf("%s: %d %s", path, w.Code, w.Body)
		}
	}
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, httptest.NewRequest("GET", "/api/v1/people", nil))
	if w.Code != 401 {
		t.Errorf("without a key: %d", w.Code)
	}
}
