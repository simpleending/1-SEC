package auth

import (
	"context"
	"fmt"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/rs/zerolog"
)

// noService stands for a connected sign-in service where nothing happens.
type noService struct{}

func (noService) Tenant() string                                               { return "sso.example.com/corp" }
func (noService) Self(context.Context) (string, error)                         { return "self", nil }
func (noService) User(context.Context, string) ([]string, error)               { return nil, nil }
func (noService) Act(context.Context, core.ActionType, string) (string, error) { return "", nil }

// offered is "alert: account" for each action that would wait for a person.
func offered(t *testing.T, settings map[string]any, steps []step) (got []string) {
	t.Helper()
	old := core.IdentityProviderTypes
	core.IdentityProviderTypes = map[string]func(string) (core.IdentityProvider, error){"keycloak": func(string) (core.IdentityProvider, error) { return noService{}, nil }}
	defer func() { core.IdentityProviderTypes = old }()
	synctest.Test(t, func(t *testing.T) {
		cfg := core.DefaultConfig()
		cfg.Modules[ModuleName] = core.ModuleConfig{Enabled: true, Settings: settings}
		cfg.Enforcement = &core.EnforcementConfig{Enabled: true, DryRun: true, ApprovalGate: core.ApprovalGateConfig{Enabled: true},
			IdentityProviders: []core.IdentityProviderConfig{{Type: "keycloak", Address: "x"}},
			Policies:          map[string]core.ResponsePolicyYAML{ModuleName: {Enabled: true, MinSeverity: "HIGH", Actions: []core.ResponseRuleYAML{{Action: "suspend_user", MinSeverity: "HIGH"}}}}}
		pipeline := core.NewAlertPipeline(zerolog.Nop(), 1000)
		kinds := map[string]string{}
		pipeline.AddHandler(func(a *core.Alert) { kinds[a.ID] = a.Type })
		re := core.NewResponseEngine(zerolog.Nop(), nil, pipeline, cfg)
		re.Start(t.Context())
		defer re.Stop()
		f := New()
		if err := f.Start(t.Context(), nil, pipeline, cfg); err != nil {
			t.Fatal(err)
		}
		for _, s := range steps {
			time.Sleep(s.after)
			e := core.NewSecurityEvent("keycloak", s.kind, core.SeverityInfo, "x")
			e.Source, e.ObservationOnly, e.SourceIP, e.Details = "collector:keycloak", true, s.from, s.details
			e.UserAgent, _ = s.details["agent"].(string)
			e.Details["tenant_id"] = "sso.example.com/corp"
			core.MarkProviderAccount(e, "keycloak")
			if e.Details["actor_id"] != "id-of-another-realm" {
				core.MarkProviderActor(e, "keycloak")
			}
			if err := f.HandleEvent(e); err != nil {
				t.Fatal(err)
			}
			synctest.Wait()
		}
		time.Sleep(time.Hour)
		synctest.Wait()
		if err := f.Stop(); err != nil {
			t.Fatal(err)
		}
		for _, r := range re.GetRecords(100, "") {
			if got = append(got, kinds[r.AlertID]+": "+r.Target); r.Action != core.ActionSuspendUser {
				t.Errorf("%+v", r)
			}
		}
	})
	slices.Sort(got)
	return slices.Compact(got)
}

func times(n int, s step) (steps []step) {
	for range n {
		more := s
		more.details = map[string]any{}
		for k, v := range s.details {
			more.details[k] = v
		}
		steps = append(steps, more)
	}
	return steps
}

func TestActionsAreForTheAttackerOnly(t *testing.T) {
	did := func(kind, from, who string, more ...any) step {
		s := signIn(time.Minute, from, who, more...)
		s.kind = kind
		return s
	}
	resets := func(by string, foreign bool) (steps []step) {
		for i := range 4 {
			s := factor(time.Minute, atWork, fmt.Sprint("victim", i), "mfa_factors_reset", by)
			if foreign {
				delete(s.details, "actor")
				s.details["actor_id"] = "id-of-another-realm"
			}
			steps = append(steps, s)
		}
		return steps
	}
	refusal := did("mfa_attempt", elsewhere, "ana", "success", "false", "method", "push", "reason", "rejected")
	wrong, colleague := did("auth_failure", elsewhere, "ana"), did("auth_failure", elsewhere, "bo")
	wrong.after, colleague.after = time.Second, time.Second
	stranger := signIn(time.Hour, elsewhere, "ana", "country", "BR")
	pause := did("auth_failure", elsewhere, "ana")
	pause.after = 40 * time.Hour // long enough for the journey
	first := did("auth_success", atHome, "ana", "session_id", "s1", "country", "DE", "agent", onWindows)
	warn := func(kind string) step { return did("provider_warning", elsewhere, "ana", "warning", kind) }
	code := did("auth_success", elsewhere, "ana", "auth_method", "deviceCode", "app_name", "Microsoft Authentication Broker")
	const ana = "ana@corp.example (id-ana) at keycloak sso.example.com/corp"
	for name, tc := range map[string]struct {
		steps    []step
		settings map[string]any
		want     []string
	}{
		"one administrator removes the factors of many": {steps: resets("desk", false), want: []string{"mfa_removed: desk@corp.example (id-desk) at keycloak sso.example.com/corp"}},
		"an administrator of another realm":             {steps: resets("", true)},
		"somebody else removes it after a strange sign-in": {steps: slices.Concat(usual("ana"), []step{stranger,
			{time.Hour, "role_change", "", map[string]any{"user_id": "id-ana", "new_role": "administrator", "granted_by": "id-chief"}},
			factor(time.Hour, atWork, "ana", "mfa_factors_reset", "desk")})},
		"removes it itself after a strange sign-in": {steps: slices.Concat(usual("ana"), []step{stranger, factor(time.Hour, elsewhere, "ana", "mfa_factors_reset", "ana")}), want: []string{"mfa_removed: " + ana}},
		"strange sign-in after the removal":         {steps: slices.Concat(usual("ana"), []step{factor(time.Hour, atWork, "ana", "mfa_factors_reset", "desk"), stranger}), want: []string{"mfa_removed: " + ana}},

		"refuses many requests":         {steps: times(14, refusal)},
		"gives in after many":           {steps: append(times(8, refusal), did("mfa_attempt", elsewhere, "ana", "success", "true", "method", "push")), want: []string{"mfa_fatigue_approved: " + ana}},
		"wrong codes":                   {steps: times(8, did("mfa_attempt", elsewhere, "ana", "success", "false", "method", "otp"))},
		"passwords are guessed":         {steps: times(40, wrong)},
		"the guessed one works":         {steps: append(times(12, wrong), did("auth_success", elsewhere, "ana")), want: []string{"post_bruteforce_login: " + ana}},
		"a colleague of the guesser":    {steps: append(times(12, colleague), did("auth_success", elsewhere, "ana"))},
		"passkey for a fake site":       {steps: times(3, did("mfa_attempt", elsewhere, "ana", "success", "false", "method", "FIDO_WEBAUTHN", "reason", "FastPass declined phishing attempt"))},
		"the person says it was them":   {steps: []step{warn("reported_by_person")}, want: []string{"provider_warning: " + ana}},
		"signed in through an attacker": {steps: []step{warn("attacker_in_the_middle")}, want: []string{"provider_warning: " + ana}},
		"new key by an administrator":   {steps: []step{warn("api_token_created"), warn("log_turned_off"), warn("identity_provider_added"), warn("impersonation")}},
		"new key after a strange sign-in": {steps: slices.Concat(usual("ana"), []step{stranger, warn("api_token_created")}),
			want: []string{"provider_warning: " + ana}},

		"risky and strange": {steps: slices.Concat(usual("ana"), []step{signIn(time.Hour, elsewhere, "ana", "risk_level", "high")}), want: []string{"risky_sign_in: " + ana}},
		"new country and device, after wrong passwords": {settings: historyOn[ModuleName],
			steps: slices.Concat(habit("ana"), []step{signIn(48*time.Hour, atHome, "ana", "country", "DE", "agent", onWindows)}, []step{pause}, times(4, wrong), []step{signIn(time.Minute, elsewhere, "ana", "country", "BR", "agent", onLinux)}),
			want:  []string{"new_sign_in_place: " + ana}},
		"both proofs are new": {steps: []step{did("user_updated", atWork, "ana", "action", "user.account.reset_password", "actor", "desk@corp.example", "actor_id", "id-desk"),
			did("user_updated", elsewhere, "ana", "action", "user.mfa.factor.activate", "actor", "ana@corp.example", "actor_id", "id-ana")}, want: []string{"account_handover: " + ana}},
		"login through a proxy":  {steps: []step{did("auth_success", elsewhere, "ana", "proxy_headers", "x-forwarded-for x-real-ip via:")}, want: []string{"aitm_proxy_detected: " + ana}},
		"code on another device": {steps: []step{code}, want: []string{"device_code_takeover: " + ana}},
		"session jumps": {steps: []step{first, did("session_activity", elsewhere, "ana", "session_id", "s1", "country", "BR", "agent", onLinux)},
			want: []string{"impossible_travel: " + ana, "session_hijack: " + ana}},
		"session goes on after its end": {settings: map[string]any{"session_state": map[string]any{"enabled": true}},
			steps: []step{first, did("logout", atHome, "ana", "session_id", "s1"), did("session_activity", atHome, "ana", "session_id", "s1", "country", "DE", "agent", onWindows)},
			want:  []string{"session_used_after_end: " + ana}},
		"token in many networks": {steps: []step{did("token_usage", atHome, "ana", "token_id", "t1"), did("token_usage", atWork, "ana", "token_id", "t1"), did("token_usage", elsewhere, "ana", "token_id", "t1"), did("token_usage", "100.24.1.9", "ana", "token_id", "t1")},
			want: []string{"stolen_token: " + ana}},
		"token after its end": {steps: []step{did("logout", atHome, "ana", "jti", "j1"), did("token_usage", elsewhere, "ana", "jti", "j1")}, want: []string{"token_reuse_post_logout: " + ana}},
		"a decoy is used": {settings: map[string]any{"decoy_accounts": []any{"trap@corp.example"}}, steps: []step{did("auth_success", elsewhere, "trap")},
			want: []string{"decoy_account_used: trap@corp.example (id-trap) at keycloak sso.example.com/corp"}},
		"a decoy is tried": {settings: map[string]any{"decoy_accounts": []any{"trap@corp.example"}}, steps: []step{did("auth_failure", elsewhere, "trap")}},
		"account of a program": {steps: []step{did("auth_success", elsewhere, "svc-backup", "logon_type", "interactive")},
			want: []string{"service_account_signin: svc-backup@corp.example (id-svc-backup) at keycloak sso.example.com/corp"}},
	} {
		t.Run(name, func(t *testing.T) {
			if got := offered(t, tc.settings, tc.steps); !slices.Equal(got, tc.want) {
				t.Errorf("got %q, want %q", got, tc.want)
			}
		})
	}
}
