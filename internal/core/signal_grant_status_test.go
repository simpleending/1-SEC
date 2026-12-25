package core

import (
	"encoding/json"
	"testing"
	"time"
)

func TestDeclaredSignalCoverageGrantStatus(t *testing.T) {
	r := newSignalRegistry(t, t.TempDir())
	legacy := signalSpec()
	legacy.ID = "legacy"
	legacy.ExpectedSignals = nil
	info, _, err := r.Enroll(legacy)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := r.Enroll(signalSpec()); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	check := func(reg *SensorRegistry, id string, at time.Time, state, profile, action, denominator string, expected int) {
		t.Helper()
		l, ok := reg.DeclaredSignalCoverage(id, at)
		if !ok {
			t.Fatal("grant not found", id)
		}
		if l.Denominator != denominator || l.Expected != expected || len(l.Rows) != expected {
			t.Fatal("changed denominator", l)
		}
		encoded, err := json.Marshal(l)
		if err != nil {
			t.Fatal(err)
		}
		var got map[string]any
		if err = json.Unmarshal(encoded, &got); err != nil {
			t.Fatal(err)
		}
		if got["grant_state"] != state || got["grant_profile"] != profile || got["next_action"] != action {
			t.Fatalf("want grant state=%s profile=%s next_action=%s; got %v/%v/%v", state, profile, action, got["grant_state"], got["grant_profile"], got["next_action"])
		}
		for _, key := range []string{"credential_id", "credential_hash", "token", "signing_key", "allow_local_response"} {
			if _, ok := got[key]; ok {
				t.Fatalf("unexpected grant attribute %s", key)
			}
		}
	}
	check(r, "legacy", now, "active", "observation_only", "review_enrollment_profile", "no_denominator", 0)
	check(r, "lab", now, "active", "observation_only", "inspect_signal_rows", "declared", 1)
	check(r, "legacy", info.CreatedAt.Add(-time.Nanosecond), "unknown", "observation_only", "check_clock", "no_denominator", 0)
	check(r, "legacy", info.ExpiresAt, "expired", "observation_only", "review_grant", "no_denominator", 0)
	if err := r.Revoke("legacy"); err != nil {
		t.Fatal(err)
	}
	check(r, "legacy", time.Now().UTC(), "revoked", "observation_only", "review_grant", "no_denominator", 0)
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	check(r, "legacy", time.Now().UTC(), "registry_unavailable", "observation_only", "check_registry", "no_denominator", 0)
	check(r, "lab", time.Now().UTC(), "registry_unavailable", "observation_only", "check_registry", "declared", 1)
	if _, ok := r.DeclaredSignalCoverage("unknown", now); ok {
		t.Fatal("nonexistent record unexpectedly found")
	}

	// Stored legacy configuration only. No credential or action route is created.
	fixture := &SensorRegistry{records: map[string]sensorRecord{"configured": {
		SensorInfo: SensorInfo{SensorSpec: SensorSpec{ID: "configured", HostID: "fixture", AllowLocalResponse: true, ExpiresAt: now.Add(time.Hour)}, CreatedAt: now.Add(-time.Minute)},
	}}}
	check(fixture, "configured", now, "active", "local_response_configured", "review_observation_only_profile", "no_denominator", 0)
}
