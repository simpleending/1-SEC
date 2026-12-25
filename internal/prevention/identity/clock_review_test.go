package identity

import (
	"testing"
	"time"
)

func TestUsedProofStaysUsedWhenTheClockIsSetBack(t *testing.T) {
	f := setup(t, Enforce)
	base := time.Now().Round(0) // the wall clock only
	now := base
	f.a.now = func() time.Time { return now }
	primary, risk := f.newPrimary(handle("a")), f.signal(RiskClear, f.scope, handle("a"), handle("6"), "")
	if first := f.a.Begin(ctx, primary, risk); first.Session.Access == "" {
		t.Fatalf("the first sign-in failed: %+v", first.Receipt)
	}
	now = base.Add(91 * time.Second)
	if other := f.a.Begin(ctx, f.newPrimary(handle("b")), f.signal(RiskClear, f.scope, handle("b"), handle("7"), "")); other.Session.Access == "" {
		t.Fatalf("a later sign-in failed: %+v", other.Receipt)
	}
	now = base.Add(2 * time.Second)
	if replay := f.a.Begin(ctx, primary, risk); replay.Session.Access != "" {
		t.Fatal("a used sign-in proof opened a second session after the clock was set back")
	}
}
