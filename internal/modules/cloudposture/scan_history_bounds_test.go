package cloudposture

import (
	"testing"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

func TestCloudSnapshotScopeAndClockBoundaries(t *testing.T) {
	now := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	at := now.Add(-time.Hour)
	var h scanHistory
	check := func(e *core.SecurityEvent, want core.InputState) {
		t.Helper()
		if got := h.observe(e, now); got != want {
			t.Fatalf("input=%q; want %q", got, want)
		}
	}
	check(snapshotFixture(at, 1), core.InputReported)
	for _, change := range []func(*core.SecurityEvent){
		func(e *core.SecurityEvent) { e.Source = "other-feed" },
		func(e *core.SecurityEvent) { e.Type = "posture_check" },
		func(e *core.SecurityEvent) { e.Details["region"] = "west" },
		func(e *core.SecurityEvent) { e.Details["provider"] = "other" },
		func(e *core.SecurityEvent) { e.Details["scope_id"] = "another" },
		func(e *core.SecurityEvent) { e.Details["tenant_id"] = "separate" },
		func(e *core.SecurityEvent) { e.Details["resource_type"] = "volume" },
		func(e *core.SecurityEvent) { e.ObservationOnly = true },
	} {
		e := snapshotFixture(at, 2)
		change(e)
		check(e, core.InputReported)
	}
	for _, key := range []string{"region", "scope_id", "provider", "observed_at", "high_count"} {
		e := snapshotFixture(at.Add(time.Minute), 99)
		delete(e.Details, key)
		check(e, core.InputMissing)
	}
	bad := snapshotFixture(at.Add(time.Minute), 99)
	bad.Details["high_count"] = 1.5
	check(bad, core.InputInconsistent)
	check(snapshotFixture(now.Add(time.Hour), 99), core.InputInconsistent)
	check(snapshotFixture(now.Add(-25*time.Hour), 99), core.InputStale)
	check(snapshotFixture(at, 1), core.InputReported) // none of the malformed records replaced it
	// Constructor-only and generic HTTP receipts still have ordinary field
	// quality. They cannot mint a scope, contradict one another or replace
	// the prior named source.
	initial := len(h.latest)
	for _, source := range []string{"", "external"} {
		anonymous := snapshotFixture(at.Add(time.Minute), 99)
		anonymous.Source = source
		check(anonymous, core.InputReported)
		anonymous.Details["resource_count"] = 100
		check(anonymous, core.InputReported)
	}
	if len(h.latest) != initial {
		t.Fatal("unnamed receipt created a new comparable scope")
	}
	check(snapshotFixture(at, 1), core.InputReported)
}

func TestCloudSnapshotBoundedHistoryAndExpiry(t *testing.T) {
	now := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	var h scanHistory
	first := snapshotFixture(now, 1)
	if got := h.observe(first, now); got != core.InputReported {
		t.Fatal(got)
	}
	for i := 1; i < maxSnapshotScopes; i++ {
		e := snapshotFixture(now, 2)
		e.Details["scope_id"] = time.Unix(int64(i), 0).UTC().Format(time.RFC3339)
		if got := h.observe(e, now); got != core.InputReported {
			t.Fatal(got)
		}
	}
	extra := snapshotFixture(now, 2)
	extra.Details["scope_id"] = "extra-scope"
	if got := h.observe(extra, now); got != core.InputUnavailable || len(h.latest) != maxSnapshotScopes {
		t.Fatalf("full history claimed new scope: %s/%d", got, len(h.latest))
	}
	if got := h.observe(snapshotFixture(now, 2), now); got != core.InputInconsistent {
		t.Fatalf("full history displaced known evidence: %s", got)
	}
	later := now.Add(25 * time.Hour)
	extra.Details["observed_at"] = later.Format(time.RFC3339)
	if got := h.observe(extra, later); got != core.InputReported || len(h.latest) != 1 {
		t.Fatalf("expired slots were not reclaimed: %s/%d", got, len(h.latest))
	}
}
