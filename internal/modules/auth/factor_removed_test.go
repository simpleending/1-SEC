package auth

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/rs/zerolog"
)

type step struct {
	after   time.Duration
	kind    string
	from    string
	details map[string]any
}

// replay runs the steps in fake time and returns "SEVERITY type" of each alert.
func replay(t *testing.T, settings map[string]map[string]any, steps []step) (told []string) {
	t.Helper()
	synctest.Test(t, func(t *testing.T) {
		pipeline := core.NewAlertPipeline(zerolog.Nop(), 1000)
		pipeline.AddHandler(func(a *core.Alert) { told = append(told, a.Severity.String()+" "+a.Type) })
		cfg := core.DefaultConfig()
		for module, s := range settings {
			cfg.Modules[module] = core.ModuleConfig{Enabled: true, Settings: s}
		}
		f := New()
		if err := f.Start(t.Context(), nil, pipeline, cfg); err != nil {
			t.Fatal(err)
		}
		for i, s := range steps {
			time.Sleep(s.after)
			e := &core.SecurityEvent{ID: fmt.Sprint(i), Type: s.kind, SourceIP: s.from, Details: s.details, Timestamp: time.Now(), ObservationOnly: true}
			e.UserAgent, _ = s.details["agent"].(string)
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

const (
	atHome, atWork, elsewhere = "198.51.100.50", "192.0.2.7", "203.0.113.66"
)

func signIn(after time.Duration, from, who string, more ...any) step {
	d := map[string]any{"username": who + "@corp.example", "user_id": "id-" + who}
	for i := 0; i+1 < len(more); i += 2 {
		d[more[i].(string)] = more[i+1]
	}
	return step{after, "auth_success", from, d}
}

func usual(who string) (steps []step) {
	for range 6 {
		steps = append(steps, signIn(24*time.Hour, atHome, who, "country", "DE"))
	}
	return steps
}

func factor(after time.Duration, from, who, change, by string) step {
	d := map[string]any{"username": who + "@corp.example", "user_id": "id-" + who, "mutation_type": change}
	if by != "" {
		d["actor"], d["actor_id"] = by+"@corp.example", "id-"+by
	}
	return step{after, "user_updated", from, d}
}

func TestSecondFactorRemoved(t *testing.T) {
	join := slices.Concat[[]step]
	role := func(who, role string) step {
		return step{0, "role_change", "", map[string]any{"user_id": "id-" + who, "new_role": role, "granted_by": "id-chief"}}
	}
	resets := func(n int, gap time.Duration) (steps []step) {
		for i := range n {
			steps = append(steps, factor(gap, atWork, fmt.Sprint("p", i), "mfa_factors_reset", "desk"))
		}
		return steps
	}
	const medium, high, low = "MEDIUM mfa_removed", "HIGH mfa_removed", "LOW mfa_removed"
	for name, tc := range map[string]struct {
		steps []step
		want  string
	}{
		"help desk resets, then a strange network signs in": {join(usual("ana"),
			[]step{factor(0, atWork, "ana", "mfa_factors_reset", "desk"), signIn(20*time.Hour, elsewhere, "ana", "country", "RU")}), high + ", " + medium},
		"the same, no country known": {join(usual("ana"),
			[]step{factor(0, atWork, "ana", "mfa_factors_reset", "desk"), signIn(time.Hour, elsewhere, "ana")}), high + ", " + medium},
		"strange network signs in and removes the factor itself": {join(usual("ana"),
			[]step{signIn(20*time.Hour, elsewhere, "ana", "country", "RU"), factor(time.Minute, elsewhere, "ana", "mfa_factor_removed", "ana"), factor(time.Minute, elsewhere, "ana", "mfa_factor_added", "ana")}), high},
		"strange network, its own factor first": {join(usual("ana"),
			[]step{signIn(20*time.Hour, elsewhere, "ana", "country", "RU"), factor(time.Minute, elsewhere, "ana", "mfa_factor_added", "ana"), factor(time.Minute, elsewhere, "ana", "mfa_factor_removed", "ana")}), high},
		"an administrator loses it":              {[]step{role("ana", "Organization administrator"), factor(time.Hour, atWork, "ana", "mfa_factors_reset", "desk")}, high},
		"an administrator from the settings":     {[]step{factor(time.Hour, atWork, "listed", "mfa_factor_removed", "listed")}, medium},
		"one account resets many people":         {resets(8, time.Minute), high + ", " + medium + ", " + medium},
		"removed at home and never replaced":     {join(usual("ana"), []step{factor(0, atHome, "ana", "mfa_factor_removed", "ana")}), low},
		"removed from an address never seen":     {[]step{factor(0, elsewhere, "ana", "mfa_factor_removed", "ana"), factor(time.Minute, elsewhere, "ana", "mfa_factor_added", "ana")}, low},
		"free text of another provider":          {[]step{{0, "user_updated", atWork, map[string]any{"username": "ana", "action": "Admin deleted security info", "initiated_by": "desk"}}}, medium},
		"Strong authentication disabled in text": {[]step{{0, "user_updated", atWork, map[string]any{"username": "ana", "action": "Disable Strong Authentication", "initiated_by": "desk"}}}, medium},

		"new phone at home":                       {join(usual("ana"), []step{factor(0, atHome, "ana", "mfa_factor_removed", "ana"), factor(3*time.Minute, atHome, "ana", "mfa_factor_added", "ana")}), ""},
		"new phone at home, added first":          {join(usual("ana"), []step{factor(0, atHome, "ana", "mfa_factor_added", "ana"), factor(3*time.Minute, atHome, "ana", "mfa_factor_removed", "ana")}), ""},
		"only added":                              {join(usual("ana"), []step{factor(0, atHome, "ana", "mfa_factor_added", "ana")}), ""},
		"refused removal":                         {[]step{{0, "user_updated", atHome, map[string]any{"username": "ana", "action": "user.mfa.factor.deactivate", "status": "failure"}}}, ""},
		"factor renamed":                          {[]step{factor(0, atHome, "ana", "mfa_factor_updated", "desk")}, ""},
		"factor allowed again":                    {[]step{factor(0, atHome, "ana", "mfa_factor_restored", "desk")}, ""},
		"traveller without any removal":           {join(usual("ana"), []step{signIn(20*time.Hour, elsewhere, "ana", "country", "RU")}), ""},
		"office network changes its last number":  {join(usual("ana"), []step{factor(0, atHome, "ana", "mfa_factor_removed", "ana"), signIn(time.Minute, "198.51.100.77", "ana"), factor(time.Minute, "198.51.100.77", "ana", "mfa_factor_added", "ana")}), ""},
		"password reset names the second factor":  {[]step{{0, "user_updated", atHome, map[string]any{"username": "ana", "action": "reset password with mfa", "actor": "ana"}}}, ""},
		"device removed that is no second factor": {[]step{{0, "user_updated", atHome, map[string]any{"username": "ana", "action": "printer removed", "actor": "ana"}}}, ""},
		"strange network two days later":          {join(usual("ana"), []step{factor(0, atWork, "ana", "mfa_factors_reset", "desk"), signIn(48*time.Hour, elsewhere, "ana")}), medium},
		"account closed, its factors go with it":  {[]step{factor(0, atWork, "ana", "account_disabled", "desk"), factor(time.Minute, atWork, "ana", "mfa_factors_reset", "desk")}, low},
		"help desk on an ordinary day":            {resets(3, 50*time.Minute), medium + ", " + medium + ", " + medium},
		"one reset logged factor by factor":       {[]step{factor(0, atWork, "ana", "mfa_factor_removed", "desk"), factor(0, atWork, "ana", "mfa_factor_removed", "desk"), factor(0, atWork, "ana", "mfa_factors_reset", "desk")}, medium},
		"lost phone, new network, usual country":  {join(usual("ana"), []step{factor(0, atWork, "ana", "mfa_factors_reset", "desk"), signIn(time.Hour, elsewhere, "ana", "country", "DE")}), medium + ", " + medium},
		"the provider does it by itself":          {[]step{{0, "user_updated", "", map[string]any{"username": "ana", "user_id": "1", "mutation_type": "mfa_factor_removed", "actor": "system@okta.com", "actor_id": "okta"}}}, low},
	} {
		t.Run(name, func(t *testing.T) {
			settings := map[string]map[string]any{"identity_monitor": {"admin_accounts": []any{"listed@corp.example"}}}
			if got := strings.Join(replay(t, settings, tc.steps), ", "); got != tc.want {
				t.Errorf("got %q, want %q", got, tc.want)
			}
		})
	}
}

func TestWaitingRemovalIsToldWhenTheEngineStops(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		cp := makeCapturingPipeline()
		f := startedModuleWithPipeline(t, cp)
		for _, s := range append(usual("ana"), factor(0, atHome, "ana", "mfa_factor_removed", "ana")) {
			time.Sleep(s.after)
			_ = f.HandleEvent(&core.SecurityEvent{Type: s.kind, SourceIP: s.from, Details: s.details})
		}
		if cp.hasAlertType("mfa_removed") {
			t.Fatal("told before the person could set up a new phone")
		}
		if _ = f.Stop(); !cp.hasAlertType("mfa_removed") {
			t.Fatal("the removal was lost at the stop")
		}
		synctest.Wait()
	})
}
