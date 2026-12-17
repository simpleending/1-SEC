package auth

import (
	"strings"
	"testing"

	"github.com/1sec-project/1sec/internal/core"
)

func TestAuthLocalSourceWindowDoesNotClaimEnforcedLockout(t *testing.T) {
	for _, lane := range []struct {
		name        string
		observation bool
	}{
		{"ordinary_event_lane", false},
		{"monitor_only_lane", true},
	} {
		t.Run(lane.name, func(t *testing.T) {
			capture := makeCapturingPipeline()
			f := startedModuleWithPipeline(t, capture)
			t.Cleanup(func() { _ = f.Stop() })
			source, other := "192.0.2.41", "192.0.2.42"

			report := func(eventType, ip, user string) {
				t.Helper()
				event := core.NewSecurityEvent("synthetic_auth", eventType, core.SeverityInfo, "ordinary sign-in report fixture")
				event.SourceIP = ip
				event.Details["username"] = user
				event.ObservationOnly = lane.observation
				if err := f.HandleEvent(event); err != nil {
					t.Fatal(err)
				}
			}
			for i := 0; i < 9; i++ {
				report("login_failure", source, "fixture-first")
			}
			report("login_attempt", source, "fixture-shared-address")
			if capture.count() != 0 {
				t.Fatal("subthreshold history incorrectly reported a source risk window")
			}

			// These reports share an address, not an account. No sign-in
			// service, actuator or response handler participates.
			report("login_failure", source, "fixture-second")
			report("login_attempt", other, "fixture-second")
			report("login_attempt", source, "fixture-shared-address")

			capture.mu.Lock()
			defer capture.mu.Unlock()
			if len(capture.alerts) != 2 {
				t.Fatal("unrelated source fired, or the two expected event types changed")
			}
			repeated, attempt := capture.alerts[0], capture.alerts[1]
			for _, alert := range capture.alerts {
				if alert.Module != ModuleName || alert.Status != core.AlertStatusOpen ||
					alert.ObservationOnly != lane.observation || alert.Metadata["source_ip"] != source {
					t.Fatal("alert module, lifecycle status, provenance lane or exact source changed")
				}
			}
			if repeated.Type != "brute_force" || repeated.Severity != core.SeverityHigh ||
				!strings.Contains(repeated.Description, "10 failed sign-in reports from IP") ||
				!strings.Contains(repeated.Description, "does not confirm an account lock") ||
				strings.Contains(repeated.Description, "fixture-") {
				t.Fatal("aggregate reports were attributed to an account or described as enforcement")
			}
			if attempt.Type != "lockout_violation" || attempt.Severity != core.SeverityMedium ||
				attempt.Title != "Sign-in Attempt During a Local Risk Window" ||
				!strings.Contains(attempt.Description, "does not confirm that the attempt was blocked") {
				t.Fatal("the tracked-source observation was described as a blocked sign-in")
			}
		})
	}
}
