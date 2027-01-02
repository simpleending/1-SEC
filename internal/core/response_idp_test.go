package core

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rs/zerolog"
)

type fakeProvider struct {
	mu      sync.Mutex
	did     []string
	names   map[string]string
	failing error
}

func (p *fakeProvider) Tenant() string                       { return "sso.example.com/corp" }
func (p *fakeProvider) Self(context.Context) (string, error) { return "u-self", p.failing }
func (p *fakeProvider) User(_ context.Context, id string) ([]string, error) {
	return []string{p.names[id], ""}, nil
}
func (p *fakeProvider) Act(_ context.Context, a ActionType, id string) (string, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.did = append(p.did, string(a)+" "+id)
	return "done", nil
}
func (p *fakeProvider) acts() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return slices.Clone(p.did)
}

func identityConfig(t *testing.T, p IdentityProvider, rules ...ResponseRuleYAML) *Config {
	old := IdentityProviderTypes
	IdentityProviderTypes = map[string]func(string) (IdentityProvider, error){"keycloak": func(string) (IdentityProvider, error) { return p, nil }}
	t.Cleanup(func() { IdentityProviderTypes = old })
	if rules == nil {
		rules = []ResponseRuleYAML{{Action: "end_sessions", MinSeverity: "HIGH"}}
	}
	return &Config{Enforcement: &EnforcementConfig{
		Enabled:           true,
		ApprovalGate:      ApprovalGateConfig{Enabled: true},
		IdentityProviders: []IdentityProviderConfig{{Type: "keycloak", Address: "https://sso.example.com/realms/corp", Protected: []string{"Boss"}}},
		Policies:          map[string]ResponsePolicyYAML{"auth_fortress": {Enabled: true, MinSeverity: "HIGH", Actions: rules}},
	}}
}

// providerAlert goes the whole way: reader, bus, module, alert.
func providerAlert(t *testing.T, user, name string, severity Severity) *Alert {
	t.Helper()
	event := NewSecurityEvent("keycloak", "auth_success", SeverityInfo, "sign-in")
	event.Source, event.ObservationOnly = "collector:keycloak", true
	event.Details = map[string]any{"user_id": user, "username": name, "tenant_id": "sso.example.com/corp"}
	MarkProviderAccount(event, "keycloak")
	return alertOver(t, event, severity)
}

func alertOver(t *testing.T, event *SecurityEvent, severity Severity) *Alert {
	t.Helper()
	data, err := json.Marshal(event)
	if err != nil {
		t.Fatal(err)
	}
	received := new(SecurityEvent)
	if err := json.Unmarshal(data, received); err != nil {
		t.Fatal(err)
	}
	return NewAlert(NewDerivedEvent(received, "auth_fortress", "post_bruteforce_login", severity, "text"), "title", "text")
}

func approveAll(t *testing.T, re *ResponseEngine) int {
	t.Helper()
	pending := re.ApprovalGate.GetPending()
	for _, pa := range pending {
		if _, err := re.ApprovalGate.Approve(pa.ID, "operator"); err != nil {
			t.Fatal(err)
		}
	}
	return len(pending)
}

func lastRecord(re *ResponseEngine) string {
	r := re.GetRecords(1, "")[0]
	return string(r.Status) + " " + r.Details + " " + r.Error
}

func TestIdentityActionNeedsAPerson(t *testing.T) {
	p := &fakeProvider{names: map[string]string{"u-ana": "ana"}}
	// Even with every switch set to "do not ask".
	cfg := identityConfig(t, p, ResponseRuleYAML{Action: "end_sessions", MinSeverity: "HIGH", SkipApproval: true})
	cfg.Enforcement.ApprovalGate.AutoApproveAbove = "LOW"
	re := testResponseEngine(t, cfg)
	re.handleAlert(providerAlert(t, "u-ana", "ana", SeverityCritical))
	if len(p.acts()) != 0 {
		t.Fatal("acted without a person:", p.acts())
	}
	pending := re.ApprovalGate.GetPending()
	if len(pending) != 1 || !strings.Contains(pending[0].Target, "ana (u-ana) at keycloak sso.example.com/corp") {
		t.Fatalf("the approval must name the account: %+v", pending)
	}
	approveAll(t, re)
	if got := p.acts(); !slices.Equal(got, []string{"end_sessions u-ana"}) {
		t.Fatal(got)
	}

	// Without the gate nothing runs.
	cfg.Enforcement.ApprovalGate.Enabled = false
	re = testResponseEngine(t, cfg)
	re.handleAlert(providerAlert(t, "u-ana", "ana", SeverityCritical))
	if len(p.acts()) != 1 {
		t.Fatal("acted without an approval gate")
	}
	e := re.executors[ActionEndSessions]
	if _, _, err := e.Execute(context.Background(), providerAlert(t, "u-ana", "ana", SeverityCritical), ResponseRule{Action: ActionEndSessions}, zerolog.Nop()); err == nil || len(p.acts()) != 1 {
		t.Fatal("the executor itself must ask for the approval")
	}
}

func TestIdentityActionDryRun(t *testing.T) {
	p := &fakeProvider{}
	cfg := identityConfig(t, p)
	cfg.Enforcement.DryRun = true
	re := testResponseEngine(t, cfg)
	re.handleAlert(providerAlert(t, "u-ana", "ana", SeverityHigh))
	if len(p.acts()) != 0 || len(re.ApprovalGate.GetPending()) != 0 || !strings.HasPrefix(lastRecord(re), string(ActionStatusDryRun)) {
		t.Fatal(p.acts(), lastRecord(re))
	}

	// Somebody turns the dry run on while an action waits.
	cfg.Enforcement.DryRun = false
	re = testResponseEngine(t, cfg)
	re.handleAlert(providerAlert(t, "u-ana", "ana", SeverityHigh))
	cfg.Enforcement.DryRun = true
	if approveAll(t, re) != 1 || len(p.acts()) != 0 || lastRecord(re) != "DRY_RUN dry run at approval execution " {
		t.Fatal(p.acts(), lastRecord(re))
	}
}

func TestIdentityActionAndAlertExceptions(t *testing.T) {
	p := &fakeProvider{names: map[string]string{"u-ana": "ana", "u-ben": "ben"}}
	re := testResponseEngine(t, identityConfig(t, p))
	re.pipeline.UseExceptions(OpenAlertExceptions(t.TempDir()))
	re.pipeline.AddHandler(re.handleAlert)
	raise := func(id, name string) *Alert {
		a := providerAlert(t, id, name, SeverityHigh)
		a.Metadata["username"] = name
		re.pipeline.Process(a)
		return a
	}
	ana := raise("u-ana", "ana")
	if n := len(re.ApprovalGate.GetPending()); n != 1 {
		t.Fatal(n, "actions wait")
	}
	if _, _, err := re.pipeline.Exceptions().Add(ana, ExceptionRequest{Match: []string{"user", "title"}, AcceptRisk: true, Reason: "a known test", Author: "noble"}); err != nil {
		t.Fatal(err)
	}
	// It was asked before the exception, and approved after it.
	if approveAll(t, re) != 1 || len(p.acts()) != 0 || !strings.HasPrefix(lastRecord(re), "SKIPPED exception ") {
		t.Fatal(p.acts(), lastRecord(re))
	}
	// The next one does not even ask.
	before := len(re.GetRecords(100, ""))
	if again := raise("u-ana", "ana"); again.ExceptedBy == "" || len(re.ApprovalGate.GetPending()) != 0 || len(re.GetRecords(100, "")) != before {
		t.Fatal("an excepted alert started something", lastRecord(re))
	}
	// Somebody else is not covered, and the record names all who matter.
	raise("u-ben", "ben")
	held := lastRecord(re)
	if approveAll(t, re) != 1 || !slices.Equal(p.acts(), []string{"end_sessions u-ben"}) {
		t.Fatal(p.acts())
	}
	r := re.GetRecords(1, "")[0]
	if !strings.HasPrefix(held, "SKIPPED held for approval: ") || r.Status != ActionStatusSuccess || r.Action != ActionEndSessions || r.Target != "ben (u-ben) at keycloak sso.example.com/corp" || r.Details != "done (approved by operator)" {
		t.Fatalf("%s, then %+v", held, r)
	}
}

func TestIdentityActionOnlyForOurOwnReaders(t *testing.T) {
	p := &fakeProvider{}
	re := testResponseEngine(t, identityConfig(t, p))
	make := func(change func(*SecurityEvent)) *Alert {
		event := NewSecurityEvent("keycloak", "auth_success", SeverityInfo, "sign-in")
		event.Source, event.ObservationOnly = "collector:keycloak", true
		event.Details = map[string]any{"user_id": "u-ana", "username": "ana", "tenant_id": "sso.example.com/corp"}
		MarkProviderAccount(event, "keycloak")
		change(event)
		return alertOver(t, event, SeverityCritical)
	}
	guessed := make(func(*SecurityEvent) {})
	guessed.Type = "password_spray"
	for name, alert := range map[string]*Alert{
		"no mark":        make(func(e *SecurityEvent) { delete(e.Details, providerMark) }),
		"own mark":       make(func(e *SecurityEvent) { e.Details[providerMark] = "keycloak:00" }),
		"another user":   make(func(e *SecurityEvent) { e.Details["user_id"] = "u-boss" }),
		"another tenant": make(func(e *SecurityEvent) { e.Details["tenant_id"] = "other" }),
		"another service": make(func(e *SecurityEvent) {
			e.Details[providerMark] = "okta" + strings.TrimPrefix(e.Details[providerMark].(string), "keycloak")
		}),
		"only a target":    guessed,
		"medium":           providerAlert(t, "u-ana", "ana", SeverityMedium),
		"no user id":       make(func(e *SecurityEvent) { delete(e.Details, "user_id") }),
		"protected":        providerAlert(t, "u-boss", "boss", SeverityCritical),
		"local sign-in":    testAlertWithIP("auth_fortress", "203.0.113.9", SeverityCritical),
		"correlated alert": func() *Alert { a := make(func(*SecurityEvent) {}); a.Module = "threat_correlator"; return a }(),
	} {
		re.handleAlert(alert)
		if n := len(re.ApprovalGate.GetPending()); n != 0 {
			t.Errorf("%s: %d actions wait for approval", name, n)
			approveAll(t, re)
		}
	}
	if len(p.acts()) != 0 {
		t.Fatal(p.acts())
	}
	// The same events open no other action either.
	local := make(func(*SecurityEvent) {})
	for _, action := range []ActionType{ActionBlockIP, ActionDisableUser, ActionCommand} {
		if responseActionAllowed(local, action) {
			t.Error(action, "must stay closed for observation-only alerts")
		}
	}
}

func TestIdentityActionOnWhoDidIt(t *testing.T) {
	p := &fakeProvider{}
	re := testResponseEngine(t, identityConfig(t, p))
	event := func() *SecurityEvent {
		e := NewSecurityEvent("keycloak", "user_updated", SeverityInfo, "factor removed")
		e.Source, e.ObservationOnly = "collector:keycloak", true
		e.Details = map[string]any{"user_id": "u-ana", "username": "ana", "actor_id": "u-desk", "actor": "desk", "tenant_id": "sso.example.com/corp"}
		MarkProviderAccount(e, "keycloak")
		return e
	}
	marked := event()
	MarkProviderActor(marked, "keycloak")
	forged := event()
	MarkProviderActor(forged, "keycloak")
	forged.Details["actor_id"] = "u-ana"
	victim := alertOver(t, event(), SeverityHigh)
	victim.Type = "mfa_bypass"
	dormant := alertOver(t, event(), SeverityHigh)
	dormant.Module, dormant.Type = "identity_monitor", "privilege_escalation"
	for name, tc := range map[string]struct {
		alert *Alert
		want  string
	}{
		"the actor":                {alertOver(t, AboutActor(marked), SeverityHigh), "desk (u-desk) at keycloak sso.example.com/corp"},
		"actor not known for sure": {alertOver(t, AboutActor(event()), SeverityHigh), ""},
		"actor was changed":        {alertOver(t, AboutActor(forged), SeverityHigh), ""},
		"nobody":                   {alertOver(t, WithoutProviderAccount(marked), SeverityHigh), ""},
		"alert about a victim":     {victim, ""},
		"role given to somebody":   {dormant, ""},
	} {
		re.handleAlert(tc.alert)
		got := ""
		for _, pa := range re.ApprovalGate.GetPending() {
			got += pa.Target
		}
		if got != tc.want {
			t.Errorf("%s: %q, want %q", name, got, tc.want)
		}
		approveAll(t, re)
	}
	if marked.Details["user_id"] != "u-ana" || marked.Details[providerMark] == nil {
		t.Error("the event itself must stay as it was")
	}
}

func TestIdentityActionProtectsAccounts(t *testing.T) {
	p := &fakeProvider{names: map[string]string{"u-renamed": "BOSS", "u-self": "onesec", "u-ana": "ana"}}
	re := testResponseEngine(t, identityConfig(t, p))
	for _, id := range []string{"u-renamed", "u-self"} { // the event has an old name
		re.handleAlert(providerAlert(t, id, "somebody", SeverityHigh))
		if approveAll(t, re) != 1 || len(p.acts()) != 0 || !strings.Contains(lastRecord(re), "protected") {
			t.Fatal(id, p.acts(), lastRecord(re))
		}
	}
	p.failing = errors.New("service down")
	re.handleAlert(providerAlert(t, "u-ana", "ana", SeverityHigh))
	if approveAll(t, re) != 1 || len(p.acts()) != 0 || !strings.Contains(lastRecord(re), "nothing was changed") {
		t.Fatal(p.acts(), lastRecord(re))
	}
}

func TestIdentityActionHourlyLimit(t *testing.T) {
	p := &fakeProvider{names: map[string]string{}}
	re := testResponseEngine(t, identityConfig(t, p, ResponseRuleYAML{Action: "end_sessions", MinSeverity: "HIGH"}, ResponseRuleYAML{Action: "suspend_user", MinSeverity: "HIGH"}))
	for _, id := range []string{"u-1", "u-2", "u-3", "u-4"} {
		re.handleAlert(providerAlert(t, id, id, SeverityHigh))
		approveAll(t, re)
	}
	if got := p.acts(); len(got) != 6 || slices.Contains(got, "end_sessions u-4") {
		t.Fatal("3 persons with 2 actions each are allowed:", got)
	}
	guard := re.executors[ActionEndSessions].(*IdentityExecutor).guard
	for id := range guard.targets[0].acted {
		guard.targets[0].acted[id] = time.Now().Add(-61 * time.Minute)
	}
	if err := guard.reserve(guard.targets[0], "u-4"); err != nil {
		t.Fatal(err)
	}
}

func TestIdentityActionSettings(t *testing.T) {
	good := func() *Config { return identityConfig(t, &fakeProvider{}) }
	if _, errs := good().Validate(); slices.ContainsFunc(errs, func(s string) bool { return strings.Contains(s, "enforcement") }) {
		t.Fatal(errs)
	}
	for want, change := range map[string]func(*EnforcementConfig){
		"type \"ldap\" is unknown":       func(e *EnforcementConfig) { e.IdentityProviders[0].Type = "ldap" },
		"address is missing":             func(e *EnforcementConfig) { e.IdentityProviders[0].Address = " " },
		"protected_users must name":      func(e *EnforcementConfig) { e.IdentityProviders[0].Protected = nil },
		"from 1 to 50":                   func(e *EnforcementConfig) { e.IdentityProviders[0].PerHour = 51 },
		"needs enforcement.identity_pro": func(e *EnforcementConfig) { e.IdentityProviders = nil },
		"approval_gate.enabled: true":    func(e *EnforcementConfig) { e.ApprovalGate.Enabled = false },
		"does not work at Entra ID": func(e *EnforcementConfig) {
			e.IdentityProviders[0].Type, e.Policies["auth_fortress"].Actions[0].Action = "entra", "require_new_password"
		},
		"cannot skip the approval": func(e *EnforcementConfig) {
			e.Policies["auth_fortress"].Actions[0].SkipApproval = true
		},
		"cannot be a step of a chain": func(e *EnforcementConfig) {
			e.ActionChains = []ActionChain{{Name: "c", Steps: []ChainStep{{Name: "s", Action: ActionSuspendUser}}}}
		},
	} {
		cfg := good()
		change(cfg.Enforcement)
		if _, errs := cfg.Validate(); !strings.Contains(strings.Join(errs, "\n"), want) {
			t.Errorf("want %q in %v", want, errs)
		}
	}
	for _, preset := range ValidPresets() {
		for module, policy := range GetPresetPolicies(preset) {
			for _, rule := range policy.Actions {
				if isIdentityAction(ActionType(rule.Action)) {
					t.Error(preset, module, "must not change accounts by default")
				}
			}
		}
	}
}
