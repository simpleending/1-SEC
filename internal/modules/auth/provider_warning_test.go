package auth

import (
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/rs/zerolog"
)

func TestPushApprovedAfterRefusals(t *testing.T) {
	push := func(after time.Duration, from, success, reason string) step {
		return step{after, "mfa_attempt", from, map[string]any{"username": "ana@corp.example", "success": success, "method": "push", "reason": reason}}
	}
	refused := func(n int, from, reason string) (steps []step) {
		for range n {
			steps = append(steps, push(time.Minute, from, "false", reason))
		}
		return steps
	}
	const told = "CRITICAL mfa_fatigue_approved"
	for name, tc := range map[string]struct {
		steps []step
		want  string
	}{
		"gives in at last":                           {slices.Concat(refused(5, elsewhere, "INVALID_CREDENTIALS"), []step{push(time.Minute, elsewhere, "true", "")}), told},
		"never answered, then approved":              {slices.Concat(usual("ana"), refused(5, elsewhere, "timeout"), []step{push(time.Minute, elsewhere, "true", "")}), told},
		"approved as a sign-in":                      {slices.Concat(refused(5, elsewhere, "denied"), []step{signIn(time.Minute, elsewhere, "ana", "auth_method", "okta_verify_push")}), told},
		"from the office, the person pressed no":     {slices.Concat(usual("ana"), refused(5, atHome, "user rejected"), []step{push(time.Minute, atHome, "true", "")}), told},
		"approved from a third address":              {slices.Concat(usual("ana"), refused(5, elsewhere, "denied"), []step{push(time.Minute, atWork, "true", "")}), told},
		"slow phone at home":                         {slices.Concat(usual("ana"), refused(5, atHome, "timeout"), []step{push(time.Minute, atHome, "true", "")}), "MEDIUM mfa_fatigue_approved"},
		"four mistakes":                              {slices.Concat(refused(4, elsewhere, "denied"), []step{push(time.Minute, elsewhere, "true", "")}), ""},
		"refused all day long, one at a time":        {slices.Concat(refused(1, elsewhere, "denied"), []step{push(61*time.Minute, elsewhere, "false", "denied"), push(61*time.Minute, elsewhere, "false", "denied"), push(61*time.Minute, elsewhere, "false", "denied"), push(61*time.Minute, elsewhere, "false", "denied"), push(time.Minute, elsewhere, "true", "")}), ""},
		"own sign-in at home during the attack":      {slices.Concat(usual("ana"), refused(5, elsewhere, "denied"), []step{push(time.Minute, atHome, "true", "")}), ""},
		"two records for each refusal":               {slices.Concat(refused(2, elsewhere, "denied"), []step{push(0, elsewhere, "false", "denied"), push(time.Minute, elsewhere, "false", "denied"), push(0, elsewhere, "false", "denied"), push(time.Minute, elsewhere, "true", "")}), ""},
		"wrong codes typed, then the right one":      {[]step{{0, "mfa_attempt", elsewhere, map[string]any{"username": "ana", "success": "false", "method": "totp"}}, {0, "mfa_attempt", elsewhere, map[string]any{"username": "ana", "success": "true", "method": "totp"}}}, ""},
		"refused and nothing else":                   {refused(5, elsewhere, "denied"), ""},
		"approved with a passkey after the refusals": {slices.Concat(refused(5, elsewhere, "denied"), []step{signIn(time.Minute, atHome, "ana", "auth_method", "webauthn")}), ""},
	} {
		t.Run(name, func(t *testing.T) {
			if got := strings.Join(replay(t, nil, tc.steps), ", "); got != tc.want {
				t.Errorf("got %q, want %q", got, tc.want)
			}
		})
	}
}

func TestProviderWarnings(t *testing.T) {
	warn := func(after time.Duration, warning string, more ...any) step {
		s := signIn(after, elsewhere, "ana", append(more, "warning", warning)...)
		s.kind = "provider_warning"
		return s
	}
	strange := slices.Concat(usual("ana"), []step{signIn(48*time.Hour, elsewhere, "ana", "country", "RU")})
	mfa := func(reason, success string) step {
		return step{0, "mfa_attempt", elsewhere, map[string]any{"username": "system@okta.com", "success": success, "method": "fastpass", "reason": reason}}
	}
	for name, tc := range map[string]struct {
		steps []step
		want  string
	}{
		"leaked password":                       {[]step{warn(0, "leaked_password"), warn(time.Hour, "leaked_password")}, "MEDIUM provider_warning"},
		"again the next day":                    {[]step{warn(0, "leaked_password"), warn(25*time.Hour, "leaked_password")}, "MEDIUM provider_warning, MEDIUM provider_warning"},
		"address on a list, a thousand times":   {[]step{warn(0, "listed_address"), warn(0, "listed_address", "username", "bo"), warn(0, "listed_address")}, "LOW provider_warning"},
		"high risk":                             {[]step{warn(0, "risky_user", "risk_level", "high")}, "HIGH provider_warning"},
		"low risk":                              {[]step{warn(0, "risky_user", "risk_level", "low")}, "LOW provider_warning"},
		"risk is over":                          {[]step{warn(0, "risky_user", "risk_level", "none")}, ""},
		"signed in through an attacker":         {[]step{signIn(0, elsewhere, "ana", "warning", "attacker_in_the_middle", "risk_level", "high"), warn(time.Hour, "attacker_in_the_middle", "risk_level", "high")}, "HIGH provider_warning"},
		"a session that looks stolen":           {[]step{warn(0, "stolen_token", "risk_level", "medium")}, "MEDIUM provider_warning"},
		"a session that is surely stolen":       {[]step{warn(0, "stolen_token", "risk_level", "high")}, "HIGH provider_warning"},
		"risk without a level":                  {[]step{warn(0, "risky_user")}, "MEDIUM provider_warning"},
		"the person says it was not them":       {[]step{warn(0, "reported_by_person")}, "HIGH provider_warning"},
		"new key for a program":                 {[]step{warn(0, "api_token_created")}, "LOW provider_warning"},
		"new key after a strange sign-in":       {slices.Concat(strange, []step{warn(time.Hour, "api_token_created")}), "HIGH provider_warning"},
		"second service after a strange one":    {slices.Concat(strange, []step{warn(time.Hour, "identity_provider_added")}), "HIGH provider_warning"},
		"unknown kind":                          {[]step{warn(0, "something new")}, "MEDIUM provider_warning"},
		"sign-in with the highest risk":         {[]step{signIn(0, atHome, "ana", "risk_level", "HIGH"), signIn(time.Hour, atHome, "ana", "risk_level", "HIGH")}, "MEDIUM risky_sign_in"},
		"the same from a strange network":       {slices.Concat(usual("ana"), []step{signIn(48*time.Hour, elsewhere, "ana", "risk_level", "high")}), "HIGH risky_sign_in"},
		"sign-in with medium risk":              {[]step{signIn(0, atHome, "ana", "risk_level", "medium")}, ""},
		"false page refused":                    {[]step{mfa("FastPass declined phishing attempt", "false"), mfa("FastPass declined phishing attempt", "false")}, "HIGH phishing_site_refused"},
		"refused for another reason":            {[]step{mfa("device not managed", "false")}, ""},
		"phishing-resistant method that worked": {[]step{mfa("phishing resistant method used", "true")}, ""},
	} {
		t.Run(name, func(t *testing.T) {
			if got := strings.Join(replay(t, nil, tc.steps), ", "); got != tc.want {
				t.Errorf("got %q, want %q", got, tc.want)
			}
		})
	}
}

func TestTravelBetweenCountriesWithFullNames(t *testing.T) {
	for name, tc := range map[string]struct {
		first, then []any
		want        string
	}{
		"full names":                 {[]any{"country", "Germany"}, []any{"country", "Vietnam"}, "MEDIUM distant_login"},
		"name and code are the same": {[]any{"country", "Germany"}, []any{"country", "DE"}, ""},
		"small country":              {[]any{"country", "Fiji"}, []any{"country", "Iceland"}, "MEDIUM distant_login"},
		"name nobody knows":          {[]any{"country", "Germany"}, []any{"country", "Atlantis"}, ""},
		// Middle to middle is 6000 km, but these two cities are neighbours.
		"over the border": {[]any{"country", "Russia", "latitude", 42.8, "longitude", 131.9}, []any{"country", "China", "latitude", 42.9, "longitude", 129.5}, ""},
		"no such point":   {[]any{"country", "Germany", "latitude", 999.0, "longitude", 1.0}, []any{"country", "Vietnam"}, "MEDIUM distant_login"},
	} {
		t.Run(name, func(t *testing.T) {
			got := replay(t, nil, []step{signIn(0, atHome, "ana", tc.first...), signIn(time.Hour, elsewhere, "ana", tc.then...)})
			if strings.Join(got, ", ") != tc.want {
				t.Errorf("got %q, want %q", got, tc.want)
			}
		})
	}
}

func TestWarningsKeepTheirNumbers(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var texts []string
		pipeline := core.NewAlertPipeline(zerolog.Nop(), 1000)
		pipeline.AddHandler(func(a *core.Alert) { texts = append(texts, a.Description) })
		f := New()
		if err := f.Start(t.Context(), nil, pipeline, core.DefaultConfig()); err != nil {
			t.Fatal(err)
		}
		for kind, w := range providerWarnings {
			_, numbers, found := strings.Cut(w.text, " MITRE ATT&CK ")
			if !found {
				t.Errorf("%s has no number", kind)
			}
			texts = nil
			e := core.NewSecurityEvent("okta", "provider_warning", core.SeverityLow, "x")
			e.ObservationOnly = true
			e.Details["warning"], e.Details["user_id"], e.Details["reason"] = kind, "u-"+kind, "MITRE ATT&CK T9999. Made by a rule"
			_ = f.HandleEvent(e)
			synctest.Wait()
			if len(texts) != 1 || !strings.HasSuffix(texts[0], " MITRE ATT&CK "+numbers) || !strings.Contains(texts[0], "Made by a rule") {
				t.Errorf("%s: %q", kind, texts)
			}
		}
		_ = f.Stop()
	})
}
