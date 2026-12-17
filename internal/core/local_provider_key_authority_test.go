package core

import (
	"bytes"
	"context"
	"encoding/json"
	"testing"
	"time"
)

// Exact registry auth and revision logic with only in-memory fictional
// records. No engine start, journal mutation, socket, or credential store.
func localKeyAuthorityFixture(t *testing.T) (*Engine, localProviderKeyEnrollment, string, string, context.CancelFunc) {
	t.Helper()
	engineCtx, cancel := context.WithCancel(t.Context())
	r := &OperatorRegistry{records: make(map[string]operatorRecord), byCredential: make(map[string]string)}
	admin := seedLocalKeyOperator(t, r, "local-operator@example.invalid", "administrator")
	viewer := seedLocalKeyOperator(t, r, "local-viewer", "viewer")
	e := &Engine{ctx: engineCtx, Operators: r}
	pin := localProviderKeyEnrollment{
		scope: LocalProviderKeyScope{Tenant: "fixture-tenant", Instance: "fixture-instance",
			Operator: "local-operator@example.invalid", Provider: "openai", Purpose: "triage"},
		actions: LocalProviderKeyInspect | LocalProviderKeyAdd,
	}
	return e, pin, admin, viewer, cancel
}

func seedLocalKeyOperator(t *testing.T, r *OperatorRegistry, id, role string) string {
	t.Helper()
	token, credential, hash, err := identityToken(OperatorTokenPrefix)
	if err != nil {
		t.Fatal("fictional named token unavailable")
	}
	now := time.Now()
	r.mu.Lock()
	defer r.mu.Unlock()
	r.setLocked(operatorRecord{OperatorInfo: OperatorInfo{
		OperatorSpec: OperatorSpec{ID: id, Role: role, ExpiresAt: now.Add(time.Hour)},
		CredentialID: credential, CreatedAt: now, UpdatedAt: now,
	}, CredentialHash: hash})
	return token
}

func denyKeyLease(t *testing.T, grant *LocalProviderKeyAuthority, scope LocalProviderKeyScope, op LocalProviderKeyAction) {
	t.Helper()
	epoch, release, err := grant.Acquire(t.Context(), scope, op)
	if release != nil {
		release()
	}
	if err != ErrOperatorPermission || epoch != ([16]byte{}) || release != nil {
		t.Fatal("denied scope received a host capability lease")
	}
}

func TestLocalProviderKeyAuthorityRequiresNamedEnrollmentAndRole(t *testing.T) {
	e, pin, admin, viewer, stop := localKeyAuthorityFixture(t)
	defer stop()
	record, ok := e.Operators.Authenticate(admin)
	if !ok || record.CredentialID == "" {
		t.Fatal("fixture does not exercise named authorization")
	}
	viewerPin := pin
	viewerPin.scope.Operator = "local-viewer"
	for _, test := range []struct {
		engine *Engine
		pin    localProviderKeyEnrollment
		token  string
	}{
		{e, localProviderKeyEnrollment{}, admin},
		{e, pin, ""},
		{e, pin, record.CredentialID}, // public operator metadata is not authentication
		{e, pin, viewer},
		{e, viewerPin, viewer}, // even explicit enrollment doesn't grant a new role
		{nil, pin, admin},
		{&Engine{Operators: e.Operators}, pin, admin}, // no real engine lifetime
	} {
		if got, err := test.engine.issueLocalProviderKeyAuthority(t.Context(), test.pin, test.token); got != nil || err != ErrOperatorPermission {
			t.Fatal("default, public metadata or a lower role became enrolled authority")
		}
	}
	grant, err := e.issueLocalProviderKeyAuthority(t.Context(), pin, admin)
	if err != nil {
		t.Fatal("exact fictional enrollment could not authorize the named admin")
	}
	if got, ok := grant.Scope(); !ok || got != pin.scope {
		t.Fatal("capability scope diverged from the trusted host pin")
	}
	epoch, release, err := grant.Acquire(t.Context(), pin.scope, LocalProviderKeyAdd)
	if err != nil || epoch == ([16]byte{}) || release == nil {
		t.Fatal("exact action did not acquire a current epoch lease")
	}
	defer release()
	if e.Operators.mu.TryLock() {
		e.Operators.mu.Unlock()
		t.Fatal("registry writes were not fenced by an admitted lease")
	}
	release()
	release() // duplicated cleanup is harmless
	for _, change := range []func(*LocalProviderKeyScope){
		func(s *LocalProviderKeyScope) { s.Tenant = "other-tenant" },
		func(s *LocalProviderKeyScope) { s.Instance = "other-instance" },
		func(s *LocalProviderKeyScope) { s.Operator = "local-viewer" },
		func(s *LocalProviderKeyScope) { s.Provider = "openrouter" },
		func(s *LocalProviderKeyScope) { s.Purpose = "deep_analysis" },
	} {
		other := pin.scope
		change(&other)
		denyKeyLease(t, grant, other, LocalProviderKeyAdd)
	}
	for _, op := range []LocalProviderKeyAction{0, LocalProviderKeyRemove, LocalProviderKeyAdd | LocalProviderKeyInspect} {
		denyKeyLease(t, grant, pin.scope, op)
	}
}

func TestLocalProviderKeyAuthorityRejectsRoleABAAndCredentialRotation(t *testing.T) {
	e, pin, admin, _, stop := localKeyAuthorityFixture(t)
	defer stop()
	old, err := e.issueLocalProviderKeyAuthority(t.Context(), pin, admin)
	if err != nil {
		t.Fatal(err)
	}
	epoch, release, err := old.Acquire(t.Context(), pin.scope, LocalProviderKeyAdd)
	if err != nil {
		t.Fatal(err)
	}
	release()
	r := e.Operators
	r.mu.Lock()
	record := r.records[pin.scope.Operator]
	prior, _ := json.Marshal(record)
	record.Role = "viewer"
	r.setLocked(record)
	r.mu.Unlock()
	denyKeyLease(t, old, pin.scope, LocalProviderKeyAdd)
	r.mu.Lock()
	record.Role = "administrator" // same token, role, timestamps, and on-disk contents
	r.setLocked(record)
	restored, _ := json.Marshal(r.records[pin.scope.Operator])
	r.mu.Unlock()
	if !bytes.Equal(prior, restored) {
		t.Fatal("local generation unexpectedly changed the operator journal representation")
	}
	denyKeyLease(t, old, pin.scope, LocalProviderKeyAdd)

	fresh, err := e.issueLocalProviderKeyAuthority(t.Context(), pin, admin)
	if err != nil {
		t.Fatal(err)
	}
	second, release, err := fresh.Acquire(t.Context(), pin.scope, LocalProviderKeyAdd)
	if err != nil {
		t.Fatal(err)
	}
	release()
	if epoch == second || second == ([16]byte{}) {
		t.Fatal("a fresh local enrollment inherited the previous authorization epoch")
	}
	replacement := seedLocalKeyOperator(t, r, pin.scope.Operator, "administrator")
	denyKeyLease(t, fresh, pin.scope, LocalProviderKeyAdd)
	if got, err := e.issueLocalProviderKeyAuthority(t.Context(), pin, admin); got != nil || err != ErrOperatorPermission {
		t.Fatal("the former operator token minted a replacement authority")
	}
	if got, err := e.issueLocalProviderKeyAuthority(t.Context(), pin, replacement); got == nil || err != nil {
		t.Fatal("current named credential could not access the independently enrolled scope")
	}
}

func TestLocalProviderKeyAuthorityRetireCancelAndRegistryFailure(t *testing.T) {
	e, pin, admin, _, stop := localKeyAuthorityFixture(t)
	defer stop()
	grant, err := e.issueLocalProviderKeyAuthority(t.Context(), pin, admin)
	if err != nil {
		t.Fatal(err)
	}
	valueCopy := *grant
	grant.retireLocalProviderKeyAuthority()
	denyKeyLease(t, &valueCopy, pin.scope, LocalProviderKeyInspect)
	fresh, err := e.issueLocalProviderKeyAuthority(t.Context(), pin, admin)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if epoch, finish, err := fresh.Acquire(ctx, pin.scope, LocalProviderKeyAdd); epoch != ([16]byte{}) || finish != nil || err != ErrOperatorPermission {
		t.Fatal("canceled caller acquired the registry")
	}
	r := e.Operators
	r.mu.Lock()
	r.failed = true
	r.mu.Unlock()
	denyKeyLease(t, fresh, pin.scope, LocalProviderKeyAdd)
	r.mu.Lock()
	r.failed = false
	r.mu.Unlock()
	stop()
	denyKeyLease(t, fresh, pin.scope, LocalProviderKeyAdd)
}
