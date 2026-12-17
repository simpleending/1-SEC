package identity

import (
	"crypto/ed25519"
	"testing"
	"time"
)

func relyingSetupInputs(t *testing.T) (Config, RelyingEnrollment, RelyingEnrollment) {
	t.Helper()
	f := setup(t, Enforce)
	until := time.Now().Add(time.Minute)
	return Config{f.scope.InstanceID, f.scope.GrantID, Enforce,
			f.idKey.Public().(ed25519.PublicKey), f.riskKey.Public().(ed25519.PublicKey)},
		RelyingEnrollment{CallerID: handle("8"), ExpiresAt: until},
		RelyingEnrollment{CallerID: handle("9"), ExpiresAt: until}
}

func TestIdentityRelyingServiceEnrollmentFailsAbsentExpiredAndSameCaller(t *testing.T) {
	cfg, app, response := relyingSetupInputs(t)
	for _, invalid := range []RelyingEnrollment{
		{},
		{CallerID: app.CallerID, ExpiresAt: response.ExpiresAt},
		{CallerID: response.CallerID, ExpiresAt: time.Now().Add(-time.Minute)},
		{CallerID: "not-a-local-reference", ExpiresAt: response.ExpiresAt},
	} {
		host, _, _, err := NewRelyingService(cfg, app, invalid)
		if err == nil || host != nil {
			t.Fatal("invalid enrollment created an authority")
		}
	}
}

func TestIdentityRelyingServiceExpiredCallerCannotReturnAfterClockRollback(t *testing.T) {
	cfg, app, response := relyingSetupInputs(t)
	response.ExpiresAt = app.ExpiresAt.Add(time.Minute)
	host, caller, revoker, err := NewRelyingService(cfg, app, response)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(host.Retire)
	s := host.state
	a := s.adapter
	now := time.Now()
	a.now = func() time.Time { return now }
	f := setup(t, Enforce)
	f.a = a
	target := handle("a")
	primary := f.newPrimary(target)
	risk := f.signal(RiskClear, f.scope, target, handle("6"), "")
	x := caller.Begin(ctx, primary, risk).Session
	if x.Access == "" {
		t.Fatal("pre-expiry control failed")
	}
	earlier := now
	now = s.app.ExpiresAt
	if caller.Access(ctx, f.scope, x.SessionID, x.Access) {
		t.Fatal("caller remained active at its exact expiry")
	}
	now = earlier
	if caller.Access(ctx, f.scope, x.SessionID, x.Access) ||
		caller.Begin(ctx, f.newPrimary(handle("b")), f.signal(RiskClear, f.scope, handle("b"), handle("6"), "")).Session != (Credentials{}) {
		t.Fatal("observed-expired caller resumed after a backward clock change")
	}
	if got := revoker.RevokeCompromised(ctx, f.signal(SessionCompromised, f.scope, x.SessionID, handle("a"), "")); got.Outcome != "committed" {
		t.Fatal("expiry of one caller disabled the enrolled response caller")
	}
}
