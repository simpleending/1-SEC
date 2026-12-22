package guard_test

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/1sec-project/1sec/pkg/guard"
)

func TestHoldReadbackAndRecovery(t *testing.T) {
	g, err := guard.NewWithHolds([]string{"192.0.2.3"}, []guard.Grant{{Operator: "calendar", Target: "agenda", Action: "read", Expires: time.Now().Add(time.Hour), PerMinute: 10}}, []guard.HoldRule{{Operator: "calendar", Name: "calendar", Seconds: 30}}, func(*http.Request) (guard.Identity, error) {
		return guard.Identity{Operator: "calendar", SourceIP: "192.0.2.3"}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	started := make(chan struct{})
	stopping := make(chan struct{})
	release := make(chan struct{})
	done := make(chan struct{})
	handler := g.ProtectInterruptible("GET", "agenda", "read", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(started)
		<-r.Context().Done()
		close(stopping)
		<-release
	}))
	request := func(h http.Handler) int {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("GET", "/", nil))
		return w.Code
	}
	wait := func(ch chan struct{}) {
		t.Helper()
		select {
		case <-ch:
		case <-time.After(time.Second * 3):
			t.Fatal("handler failed to transition")
		}
	}
	go func() { defer close(done); request(handler) }()
	wait(started)
	old := g.Holds()[0]
	paused, err := g.ChangeHold(guard.HoldCommand{Name: old.Name, Revision: old.Revision, Operation: "pause"})
	if err != nil || paused.Running != 1 || paused.Interrupted != 1 || paused.Drained != 0 {
		t.Fatal(err, paused)
	}
	wait(stopping)
	probe := g.ProtectInterruptible("GET", "agenda", "read", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) }))
	if request(probe) != 403 {
		t.Fatal("pause did not stop admission")
	}
	if g.Holds()[0].Drained != 0 {
		t.Fatal("cancel treated as a return")
	}
	close(release)
	wait(done)
	observed := g.Holds()[0]
	if observed.Running != 0 || observed.Drained != 1 || observed.Denied != 1 {
		t.Fatal(observed)
	}
	if _, err := g.ChangeHold(guard.HoldCommand{Name: old.Name, Revision: old.Revision, Operation: "release"}); err == nil {
		t.Fatal("stale revision accepted")
	}
	if _, err := g.ChangeHold(guard.HoldCommand{Name: old.Name, Revision: paused.Revision, Operation: "release"}); err != nil || request(probe) != 204 {
		t.Fatal("recovery", err)
	}
}
