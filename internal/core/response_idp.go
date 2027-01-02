package core

import (
	"cmp"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/rs/zerolog"
)

// Actions at a sign-in service. They change an account of a person, so each one
// needs a human approval, whatever the other approval settings say.
//
// Events of these services are observation-only and can start no local action.
// This file is the one exception, and it goes only back to the service that
// reported the event.
const (
	ActionEndSessions        ActionType = "end_sessions"
	ActionSuspendUser        ActionType = "suspend_user"
	ActionRequireNewPassword ActionType = "require_new_password"
)

var identityActions = []ActionType{ActionEndSessions, ActionSuspendUser, ActionRequireNewPassword}

func isIdentityAction(a ActionType) bool { return slices.Contains(identityActions, a) }

// IdentityProviderConfig is one service under enforcement.identity_providers.
type IdentityProviderConfig struct {
	Type      string   `yaml:"type"`    // keycloak, okta or entra
	Address   string   `yaml:"address"` // as in log_path of the collector
	Protected []string `yaml:"protected_users"`
	PerHour   int      `yaml:"max_people_per_hour,omitempty"`
}

const (
	identityPerHour    = 3
	maxIdentityPerHour = 50
	identityTimeout    = 60 * time.Second
)

// IdentityProvider can change accounts of one service with its own write access.
type IdentityProvider interface {
	// Tenant is the tenant_id that the reader of this service puts on events.
	Tenant() string
	// Self is the account that the write access belongs to.
	Self(ctx context.Context) (id string, err error)
	User(ctx context.Context, id string) (names []string, err error)
	Act(ctx context.Context, action ActionType, id string) (done string, err error)
}

// IdentityProviderTypes is filled by the package that talks to the services.
var IdentityProviderTypes = map[string]func(address string) (IdentityProvider, error){}

// providerAccount is an account that our own reader of a service reported.
type providerAccount struct{ kind, tenant, id, name string }

func (a *providerAccount) label() string {
	name := a.name
	if name == "" {
		name = "user"
	}
	return fmt.Sprintf("%s (%s) at %s %s", name, a.id, a.kind, a.tenant)
}

// The mark must survive the event bus, which carries text, and nobody who sends
// events may be able to write it. So it is signed with a key of this process.
var providerMarkKey = func() []byte {
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		panic(err)
	}
	return key
}()

const providerMark = "provider_mark"

func providerSignature(kind, tenant, id string) string {
	mac := hmac.New(sha256.New, providerMarkKey)
	fmt.Fprintf(mac, "%q %q %q", kind, tenant, id)
	return kind + ":" + hex.EncodeToString(mac.Sum(nil))
}

// MarkProviderAccount says that our own reader of a sign-in service read the
// user_id of this event there. Only such accounts can be changed by an action.
func MarkProviderAccount(event *SecurityEvent, kind string) {
	id, _ := event.Details["user_id"].(string)
	if event.Details["group_id"] == id {
		return // the event is about a group
	}
	if tenant := eventTenant(event); id != "" && tenant != "" && tenant != invalidTenant {
		event.Details[providerMark] = providerSignature(kind, tenant, id)
	}
}

const providerActorMark = "provider_actor_mark"

// MarkProviderActor says the same about the actor_id, for a reader that knows
// that the actor is a user of this service too.
func MarkProviderActor(event *SecurityEvent, kind string) {
	id, _ := event.Details["actor_id"].(string)
	if tenant := eventTenant(event); id != "" && tenant != "" && tenant != invalidTenant {
		event.Details[providerActorMark] = providerSignature(kind, tenant, id)
	}
}

// AboutActor is this event for an alert about who did it. Without the change
// the alert would name the person it was done to, and an action would hit them.
func AboutActor(event *SecurityEvent) *SecurityEvent {
	about := WithoutProviderAccount(event)
	mark := about.Details[providerActorMark]
	about.entities, about.subject = nil, nil
	for to, from := range map[string]string{"user_id": "actor_id", "username": "actor", "account_id": "", "user": "", "email": ""} {
		delete(about.Details, to)
		if value, ok := event.Details[from].(string); ok && value != "" {
			about.Details[to] = value
		}
	}
	if mark != nil {
		about.Details[providerMark] = mark // checked like every mark
	}
	return about
}

// WithoutProviderAccount is this event for an alert that must start no action at
// the sign-in service, because nobody knows who is behind it.
func WithoutProviderAccount(event *SecurityEvent) *SecurityEvent {
	out := *event
	out.providerAccount, out.Details = nil, maps.Clone(event.Details)
	delete(out.Details, providerMark)
	return &out
}

func providerAccountOf(event *SecurityEvent) *providerAccount {
	mark, _ := event.Details[providerMark].(string)
	kind, _, found := strings.Cut(mark, ":")
	if !found {
		return nil
	}
	id, _ := event.Details["user_id"].(string)
	tenant := eventTenant(event)
	if !hmac.Equal([]byte(mark), []byte(providerSignature(kind, tenant, id))) {
		return nil
	}
	name, _ := event.Details["username"].(string)
	return &providerAccount{kind, tenant, id, strings.ToValidUTF8(name[:min(len(name), 128)], "")}
}

type identityTarget struct {
	IdentityProvider
	kind      string
	protected []string
	perHour   int
	acted     map[string]time.Time // by user ID, under the lock of the guard
}

// identityGuard is shared by the three actions, so that the hourly limit counts
// persons and not actions.
type identityGuard struct {
	targets []*identityTarget
	mu      sync.Mutex
}

func newIdentityGuard(cfg *EnforcementConfig) (*identityGuard, error) {
	g := &identityGuard{}
	if cfg == nil {
		return g, nil
	}
	for _, p := range cfg.IdentityProviders {
		connect := IdentityProviderTypes[p.Type]
		if connect == nil {
			return nil, fmt.Errorf("enforcement.identity_providers: type %q is unknown", p.Type)
		}
		provider, err := connect(p.Address)
		if err != nil {
			return nil, fmt.Errorf("enforcement.identity_providers: %w", err)
		}
		protected := make([]string, len(p.Protected))
		for i, name := range p.Protected {
			protected[i] = strings.ToLower(strings.TrimSpace(name))
		}
		g.targets = append(g.targets, &identityTarget{provider, p.Type, protected, cmp.Or(p.PerHour, identityPerHour), map[string]time.Time{}})
	}
	return g, nil
}

// identityIssues checks the settings without the secrets.
func (ec *EnforcementConfig) identityIssues() (errs []string) {
	for i, p := range ec.IdentityProviders {
		where := fmt.Sprintf("enforcement.identity_providers[%d]", i)
		if !slices.Contains([]string{"keycloak", "okta", "entra"}, p.Type) {
			errs = append(errs, fmt.Sprintf("%s.type %q is unknown (valid: keycloak, okta, entra)", where, p.Type))
		}
		if strings.TrimSpace(p.Address) == "" {
			errs = append(errs, where+".address is missing")
		}
		if len(p.Protected) == 0 || slices.ContainsFunc(p.Protected, func(s string) bool { return strings.TrimSpace(s) == "" }) {
			errs = append(errs, where+".protected_users must name at least one account that is never touched, such as your emergency administrator")
		}
		if p.PerHour < 0 || p.PerHour > maxIdentityPerHour {
			errs = append(errs, fmt.Sprintf("%s.max_people_per_hour must be from 1 to %d", where, maxIdentityPerHour))
		}
	}
	for _, chain := range ec.ActionChains {
		for _, step := range chain.Steps {
			if isIdentityAction(step.Action) {
				errs = append(errs, fmt.Sprintf("enforcement.action_chains %q: %s cannot be a step of a chain", chain.Name, step.Action))
			}
		}
	}
	for module, policy := range ec.Policies {
		for i, rule := range policy.Actions {
			if !isIdentityAction(ActionType(rule.Action)) {
				continue
			}
			where := fmt.Sprintf("enforcement.policies.%s.actions[%d] %s", module, i, rule.Action)
			if len(ec.IdentityProviders) == 0 {
				errs = append(errs, where+" needs enforcement.identity_providers")
			} else if ActionType(rule.Action) == ActionRequireNewPassword && !slices.ContainsFunc(ec.IdentityProviders, func(p IdentityProviderConfig) bool { return p.Type != "entra" }) {
				errs = append(errs, where+" does not work at Entra ID; use end_sessions and suspend_user")
			}
			if !ec.ApprovalGate.Enabled {
				errs = append(errs, where+" needs enforcement.approval_gate.enabled: true, because a person must approve it")
			}
			if rule.SkipApproval {
				errs = append(errs, where+" cannot skip the approval")
			}
		}
	}
	return errs
}

func (g *identityGuard) target(a *providerAccount) *identityTarget {
	for _, t := range g.targets {
		if a != nil && t.kind == a.kind && t.Tenant() == a.tenant {
			return t
		}
	}
	return nil
}

func (t *identityTarget) isProtected(names ...string) bool {
	return slices.ContainsFunc(names, func(name string) bool {
		return name != "" && slices.Contains(t.protected, strings.ToLower(strings.TrimSpace(name)))
	})
}

// reserve takes one place of the hourly limit. Two actions for one person need
// one place.
func (g *identityGuard) reserve(t *identityTarget, id string) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	now := time.Now()
	for other, at := range t.acted {
		if now.Sub(at) >= time.Hour {
			delete(t.acted, other)
		}
	}
	if _, again := t.acted[id]; again {
		return nil
	}
	if len(t.acted) >= t.perHour {
		return fmt.Errorf("%d persons were already changed within an hour, which is the limit", t.perHour)
	}
	t.acted[id] = now
	return nil
}

type approvedKey struct{}

// IdentityExecutor runs one of the three actions.
type IdentityExecutor struct {
	action ActionType
	guard  *identityGuard
}

func (e *IdentityExecutor) Validate(ResponseRule) error { return nil }

func (e *IdentityExecutor) missingTarget(alert *Alert) string {
	account := alert.providerAccount
	t := e.guard.target(account)
	switch {
	case account == nil:
		return "the alert names no account that a connected sign-in service reported"
	case t == nil:
		return "no write access is set for this sign-in service"
	case t.isProtected(account.id, account.name):
		return "this account is protected"
	case t.kind == "entra" && e.action == ActionRequireNewPassword:
		return "Entra ID asks for a new password only together with a password that somebody sets"
	}
	return ""
}

func (e *IdentityExecutor) Execute(ctx context.Context, alert *Alert, _ ResponseRule, logger zerolog.Logger) (target, details string, err error) {
	if why := e.missingTarget(alert); why != "" {
		return "", "", errors.New(why)
	}
	account := alert.providerAccount
	target = account.label()
	if ctx.Value(approvedKey{}) != true {
		return target, "", errors.New("a person must approve this action")
	}
	t := e.guard.target(account)
	ctx, cancel := context.WithTimeout(ctx, identityTimeout)
	defer cancel()
	self, err := t.Self(ctx)
	if err != nil {
		return target, "", fmt.Errorf("the account of the write access is unknown, so nothing was changed: %w", err)
	}
	// Asked again with the ID: the name in an old event can be wrong by now.
	names, err := t.User(ctx, account.id)
	if err != nil {
		return target, "", fmt.Errorf("the account cannot be read, so nothing was changed: %w", err)
	}
	if account.id == self || t.isProtected(append(names, account.id)...) {
		return target, "", errors.New("this account is protected; nothing was changed")
	}
	if err := e.guard.reserve(t, account.id); err != nil {
		return target, "", err
	}
	details, err = t.Act(ctx, e.action, account.id)
	logger.Warn().Str("action", string(e.action)).Str("user_id", account.id).Str("provider", account.kind).Bool("failed", err != nil).Msg("action at the sign-in service")
	return target, details, err
}

// takenOver are the alerts that say who the attacker is: somebody works with the
// account that the alert names. All others may be about a victim, and to turn
// that account off would do the work of the attacker. A new alert belongs here
// only when its event names the account in wrong hands, and when a test shows it.
var takenOver = []string{
	"auth_fortress/account_handover", "auth_fortress/aitm_proxy_detected", "auth_fortress/decoy_account_used", "auth_fortress/device_code_takeover", "auth_fortress/impossible_travel",
	"auth_fortress/mfa_fatigue_approved", "auth_fortress/mfa_removed", "auth_fortress/new_sign_in_place", "auth_fortress/post_bruteforce_login",
	"auth_fortress/provider_warning", "auth_fortress/risky_sign_in", "auth_fortress/service_account_signin", "auth_fortress/session_hijack",
	"auth_fortress/session_used_after_end", "auth_fortress/stolen_token", "auth_fortress/token_reuse_post_logout",
	"identity_monitor/dormant_account_active", "identity_monitor/offboarded_account_active", "identity_monitor/self_privilege_grant",
}

// identityActionAllowed is the rule for alerts from observation-only events.
func identityActionAllowed(alert *Alert) bool {
	return slices.Contains(takenOver, alert.Module+"/"+alert.Type) && alert.providerAccount != nil && alert.Sensor == nil && alert.Severity >= SeverityHigh && !responseAdvisoryOnly(alert)
}
