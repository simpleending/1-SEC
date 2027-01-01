package auth

import (
	"fmt"
	"testing"
	"testing/synctest"
	"time"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/rs/zerolog"
)

func count(list []string, want string) (n int) {
	for _, one := range list {
		if one == want {
			n++
		}
	}
	return n
}

// One service brings its records after seconds, another after minutes. Each has
// its own time, and neither may start the count of the other again.
func TestTwoServicesWithDifferentDelays(t *testing.T) {
	send := func(late time.Duration, n int, pause time.Duration, people int, services ...string) (told []string) {
		synctest.Test(t, func(t *testing.T) {
			pipeline := core.NewAlertPipeline(zerolog.Nop(), 1000)
			pipeline.AddHandler(func(a *core.Alert) { told = append(told, a.Severity.String()+" "+a.Type) })
			f := New()
			if err := f.Start(t.Context(), nil, pipeline, core.DefaultConfig()); err != nil {
				t.Fatal(err)
			}
			for i := range n {
				s := services[i%len(services)]
				at := time.Now()
				if s == "entra" {
					at = at.Add(-late)
				}
				who := fmt.Sprint("p", i/len(services)%people)
				_ = f.HandleEvent(&core.SecurityEvent{ID: fmt.Sprint(i), Type: "auth_failure", Source: "collector:" + s, ObservationOnly: true, SourceIP: elsewhere,
					Details: map[string]any{"username": who, "user_id": "id-" + who, "provider": s, "reason": "wrong password", "event_time": at.UTC().Format(time.RFC3339Nano)}})
				time.Sleep(pause)
			}
			if err := f.Stop(); err != nil {
				t.Fatal(err)
			}
		})
		return told
	}
	same := send(0, 400, time.Second, 3, "okta", "entra")
	late := send(3*time.Minute, 400, time.Second, 3, "okta", "entra")
	if count(same, "HIGH brute_force") < 5 || count(late, "HIGH brute_force") < 5 {
		t.Errorf("without delay %d alerts, with delay %d", count(same, "HIGH brute_force"), count(late, "HIGH brute_force"))
	}
	// Six tries a minute at each: only together are they many.
	if got := send(0, 60, 5*time.Second, 3, "okta", "entra"); count(got, "HIGH brute_force") == 0 || count(got, "HIGH brute_force") > 5 {
		t.Errorf("few at each service: %q", got)
	}
	if got := send(0, 12, 20*time.Second, 3, "okta", "entra"); len(got) != 0 {
		t.Errorf("a few typing mistakes: %q", got)
	}
}

// Twelve accounts at each service: only together are they a spray.
func TestSprayOverTwoServicesWithDifferentDelays(t *testing.T) {
	for _, delay := range []time.Duration{0, 12 * time.Minute} {
		synctest.Test(t, func(t *testing.T) {
			f := New()
			ps := NewPasswordSprayDetector()
			ps.clock = &f.clock
			found := false
			add := func(source, who string, at time.Time) {
				e := &core.SecurityEvent{Source: "collector:" + source, Details: map[string]any{"event_time": at.UTC().Format(time.RFC3339Nano)}}
				_ = f.clock.during(e, func() error {
					ps.RecordFailure(elsewhere, who)
					found = ps.Check().Detected || found
					return nil
				})
			}
			for i := range 12 {
				add("entra", fmt.Sprint("e", i), time.Now().Add(-delay))
				time.Sleep(9 * time.Second)
			}
			for i := range 12 {
				add("okta", fmt.Sprint("o", i), time.Now())
				time.Sleep(9 * time.Second)
			}
			if !found {
				t.Errorf("%s late: not found", delay)
			}
			time.Sleep(sprayWindow)
			add("okta", "later", time.Now())
			if ps.kept != 1 {
				t.Errorf("%s late: %d failures are kept", delay, ps.kept)
			}
		})
	}
}
