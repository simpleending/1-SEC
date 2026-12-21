package guard_test

import (
	"errors"
	"github.com/1sec-project/1sec/pkg/guard"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestReportingJob(t *testing.T) {
	calls := 0
	active := true
	g, err := guard.New([]string{"192.0.2.1"}, []guard.Grant{{Operator: "team/reporter", Target: "team/catalog", Action: "read", Expires: time.Now().Add(time.Hour), PerMinute: 1}}, func(*http.Request) (guard.Identity, error) {
		if !active {
			return guard.Identity{}, errors.New("withdrawn")
		}
		return guard.Identity{Operator: "team/reporter", SourceIP: "192.0.2.1"}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { calls++; w.WriteHeader(204) })
	for _, tc := range []struct {
		resource, operation string
		active              bool
		status              int
	}{
		{"team/catalog", "write", true, 403}, {"other/catalog", "read", true, 403}, {"team/catalog", "read", false, 403}, {"team/catalog", "read", true, 204}, {"team/catalog", "read", true, 429},
	} {
		active = tc.active
		w := httptest.NewRecorder()
		g.Protect("GET", tc.resource, tc.operation, next).ServeHTTP(w, httptest.NewRequest("GET", "/", nil))
		if w.Code != tc.status {
			t.Fatalf("got %d want %d", w.Code, tc.status)
		}
	}
	if calls != 1 {
		t.Fatal(calls)
	}
}
