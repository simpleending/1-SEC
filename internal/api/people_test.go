package api

import (
	"net/http/httptest"
	"strings"
	"testing"
)

func TestPeopleAndComputers(t *testing.T) {
	for _, name := range []string{"people", "computers"} {
		t.Run(name, func(t *testing.T) { testRiskList(t, name) })
	}
}

func testRiskList(t *testing.T, name string) {
	handler := newTestServer(testEngineWithAuth("test-key")).server.Handler
	for path, want := range map[string]int{"/api/v1/" + name: 200, "/api/v1/" + name + "?limit=0": 400, "/api/v1/" + name + "?limit=x": 400, "/api/v1/" + name + "?limit=1001": 400} {
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, authedReq(httptest.NewRequest("GET", path, nil)))
		if w.Code != want || want == 200 && !strings.Contains(w.Body.String(), `"`+name+`":[]`) {
			t.Errorf("%s: %d %s", path, w.Code, w.Body)
		}
	}
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, httptest.NewRequest("GET", "/api/v1/"+name, nil))
	if w.Code != 401 {
		t.Errorf("without a key: %d", w.Code)
	}
}
