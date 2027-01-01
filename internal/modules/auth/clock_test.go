package auth

import (
	"fmt"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/rs/zerolog"
)

// readLate gives the steps to the engine at once, as a reader does after a
// pause. Each event holds the time at which it happened.
func readLate(t *testing.T, source string, steps []step) (told []string) {
	t.Helper()
	synctest.Test(t, func(t *testing.T) {
		pipeline := core.NewAlertPipeline(zerolog.Nop(), 1000)
		pipeline.AddHandler(func(a *core.Alert) { told = append(told, a.Severity.String()+" "+a.Type) })
		f := New()
		if err := f.Start(t.Context(), nil, pipeline, core.DefaultConfig()); err != nil {
			t.Fatal(err)
		}
		total := time.Hour
		for _, s := range steps {
			total += s.after
		}
		at := time.Now()
		time.Sleep(total)
		for i, s := range steps {
			at = at.Add(s.after)
			e := &core.SecurityEvent{ID: fmt.Sprint(i), Type: s.kind, Source: source, SourceIP: s.from, Details: s.details, Timestamp: time.Now(), ObservationOnly: true}
			e.Details["event_time"] = at.UTC().Format(time.RFC3339Nano)
			if err := f.HandleEvent(e); err != nil {
				t.Fatal(err)
			}
		}
		time.Sleep(time.Hour)
		synctest.Wait()
		if err := f.Stop(); err != nil {
			t.Fatal(err)
		}
	})
	slices.Sort(told)
	return told
}

func TestEventsReadAfterAPause(t *testing.T) {
	flight := slices.Concat(usual("ana"), []step{signIn(40*time.Hour, elsewhere, "ana", "country", "TH")})
	tooFast := slices.Concat(usual("ana"), []step{signIn(4*time.Hour, elsewhere, "ana", "country", "TH")})
	failures := func(gap time.Duration) (steps []step) {
		for i := range 12 {
			steps = append(steps, step{gap, "auth_failure", atWork, map[string]any{"username": fmt.Sprint("p", i), "user_id": fmt.Sprint("id", i)}})
		}
		return steps
	}
	var codes []step
	for range 12 { // one wrong code every five hours
		codes = append(codes, step{5 * time.Hour, "mfa_attempt", atHome, map[string]any{"username": "ana", "user_id": "id-ana", "success": "false", "method": "otp"}})
	}
	late := slices.Concat(usual("ana"), []step{factor(24*time.Hour, atWork, "ana", "mfa_factors_reset", "desk"), signIn(60*time.Hour, elsewhere, "ana", "country", "DE")})
	for name, tc := range map[string]struct {
		steps []step
		want  []string
	}{
		"a flight":                       {flight, nil},
		"too fast for a flight":          {tooFast, []string{"MEDIUM distant_login"}},
		"typing mistakes in two days":    {failures(4 * time.Hour), nil},
		"the same number in a minute":    {failures(4 * time.Second), []string{"HIGH brute_force"}},
		"wrong codes in two days":        {codes, nil},
		"new network days after a reset": {late, []string{"MEDIUM mfa_removed"}},
	} {
		if got := readLate(t, "collector:keycloak", tc.steps); !slices.Equal(got, tc.want) {
			t.Errorf("%s: got %q, want %q", name, got, tc.want)
		}
	}
	// A time that somebody else wrote does not count.
	if got := readLate(t, "api", failures(4*time.Hour)); !slices.Contains(got, "HIGH brute_force") {
		t.Errorf("events of others: %q", got)
	}
}

func TestInventedNamesPushNobodyOut(t *testing.T) {
	w := newAccountWatch()
	for range 6 {
		w.signedIn("ana", atHome, "DE", spot{})
	}
	w.changed("new", "the help desk")
	for i := range 50001 {
		w.failed(fmt.Sprint("nobody", i), "203.0.113.1")
	}
	if stranger, _ := w.stranger("ana", elsewhere, "VN"); !stranger {
		t.Error("the usual places of ana are gone")
	}
	if _, by := w.resetBy("new"); by == "" {
		t.Error("the reset by the help desk is gone")
	}
	if n := w.others.Len(); n != 20000 {
		t.Errorf("%d invented names are kept", n)
	}
	// Somebody who signs in for the first time keeps what was counted before.
	for range slowFailures {
		w.failed("bo", "203.0.113.2")
	}
	if guessed, _ := w.signedIn("bo", "203.0.113.2", "", spot{}); !guessed || w.others.Contains("bo") || !w.accounts.Contains("bo") {
		t.Error("the failures before the first sign-in were lost")
	}
}

// A flood of names between two guesses does not hide who is being guessed.
func TestAFloodHidesNoSlowGuessing(t *testing.T) {
	w := newAccountWatch()
	w.failed("ana", elsewhere)
	slow, n := false, 0
	for range slowFailures - 1 {
		now, _ := w.failed("ana", elsewhere)
		slow = slow || now
		for range 21000 {
			n++
			w.failed(fmt.Sprint("nobody", n), "203.0.113.1")
		}
	}
	if !slow {
		t.Error("the guessing of ana was lost")
	}
	for i := range 25000 {
		w.failed(fmt.Sprint("twice", i), "203.0.113.1")
		w.failed(fmt.Sprint("twice", i), "203.0.113.1")
	}
	if w.others.Len() > 20000 || w.again.Len() != 20000 {
		t.Errorf("%d and %d names are kept", w.others.Len(), w.again.Len())
	}
}

func TestAStrongerPlaceOnTheSameDay(t *testing.T) {
	wrong := times(4, step{time.Minute, "auth_failure", elsewhere, map[string]any{"username": "ana@corp.example", "user_id": "id-ana"}})
	trip := signIn(48*time.Hour, "100.64.0.1", "ana", "country", "AT", "agent", onIPhone)
	attack := func(country string) step {
		return signIn(time.Minute, elsewhere, "ana", "country", country, "agent", onLinux)
	}
	again := signIn(time.Minute, "192.0.2.200", "ana", "country", "CH", "agent", "Mozilla/5.0 (Windows NT 10.0) Firefox/140.0")
	for name, tc := range map[string]struct {
		steps []step
		want  []string
	}{
		"only the trip":          {[]step{trip}, []string{"MEDIUM new_sign_in_place"}},
		"then an attack":         {slices.Concat([]step{trip}, wrong, []step{attack("CH")}), []string{"HIGH new_sign_in_place", "MEDIUM new_sign_in_place"}},
		"from another continent": {slices.Concat([]step{trip}, wrong, []step{attack("BR")}), []string{"HIGH new_sign_in_place", "MEDIUM distant_login", "MEDIUM new_sign_in_place"}},
		"then a second trip":     {[]step{trip, again}, []string{"MEDIUM new_sign_in_place"}},
		"after the attack":       {slices.Concat([]step{trip}, wrong, []step{attack("CH"), again}), []string{"HIGH new_sign_in_place", "MEDIUM new_sign_in_place"}},
	} {
		if got := replay(t, historyOn, slices.Concat(habit("ana"), tc.steps)); !slices.Equal(got, tc.want) {
			t.Errorf("%s: got %q, want %q", name, got, tc.want)
		}
	}
}
