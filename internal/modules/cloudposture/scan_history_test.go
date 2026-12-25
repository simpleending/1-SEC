package cloudposture

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

func snapshotFixture(at time.Time, resourceCount int) *core.SecurityEvent {
	e := core.NewSecurityEvent("fictional-feed", "config_scan", core.SeverityInfo, "supplied report")
	e.Source = "fixture-snapshot-producer"
	e.Details = map[string]any{"provider": "fictional", "region": "east", "scope_id": "private-scope-fixture", "scan_complete": true, "resource_count": resourceCount, "critical_count": 0, "high_count": 0, "observed_at": at.Format(time.RFC3339Nano)}
	return e
}

func TestSuppliedCloudSnapshotsReconcileAtModuleEntry(t *testing.T) {
	m := startedModule(t)
	defer m.Stop()
	at := time.Now().UTC().Truncate(time.Second).Add(-time.Hour)
	check := func(e *core.SecurityEvent, want core.InputState) {
		t.Helper()
		if err := m.HandleEvent(e); err != nil {
			t.Fatal(err)
		}
		if got := m.InputSummary().Last; got != want {
			t.Fatalf("last input=%q; want %q", got, want)
		}
	}
	check(snapshotFixture(at, 3), core.InputReported)
	check(snapshotFixture(at, 3), core.InputReported) // same report is not a contradiction
	check(snapshotFixture(at, 4), core.InputInconsistent)
	check(snapshotFixture(at, 3), core.InputInconsistent) // original replay cannot erase conflict
	check(snapshotFixture(at.Add(-time.Second), 2), core.InputStale)
	check(snapshotFixture(at.Add(time.Second), 2), core.InputReported)
	partial := snapshotFixture(at.Add(2*time.Second), 0)
	partial.Details["scan_complete"] = false
	check(partial, core.InputUnavailable)
	check(snapshotFixture(at.Add(time.Second), 2), core.InputStale) // cannot reinstate old coverage
	check(snapshotFixture(at.Add(2*time.Second), 3), core.InputInconsistent)
	check(snapshotFixture(at.Add(3*time.Second), 0), core.InputUnavailable) // complete but empty
	check(snapshotFixture(at.Add(4*time.Second), 3), core.InputReported)
	s := m.InputSummary()
	if s.Samples != 11 || s.Reported != 4 || s.Inconsistent != 3 || s.Stale != 2 || s.Unavailable != 2 {
		t.Fatalf("one outcome per receipt: %+v", s)
	}
	wire, err := json.Marshal(s)
	if err != nil || strings.Contains(string(wire), "private-scope-fixture") || strings.Contains(string(wire), "fictional-feed") {
		t.Fatal("private scope belongs outside aggregate module status")
	}
}

func TestCloudSnapshotHostWorkloadEvidenceSeparation(t *testing.T) {
	m := startedModule(t)
	defer m.Stop()
	at := time.Now().UTC().Truncate(time.Second).Add(-time.Hour)
	observe := func(at time.Time, n int, hints map[string]any, want core.InputState) {
		t.Helper()
		e := snapshotFixture(at, n)
		for k, v := range hints {
			e.Details[k] = v
		}
		if err := m.HandleEvent(e); err != nil {
			t.Fatal(err)
		}
		if got := m.InputSummary().Last; got != want {
			t.Fatalf("got %s; want %s", got, want)
		}
	}
	a := map[string]any{"host_id": "host-a", "workload_id": "work-a"}
	b := map[string]any{"host_id": "host-a", "workload_id": "work-b"}
	observe(at, 3, nil, core.InputReported)
	observe(at, 4, a, core.InputReported)
	observe(at, 5, b, core.InputReported)
	observe(at, 6, map[string]any{"host_id": "host-b", "workload_id": "work-a"}, core.InputReported)
	observe(at, 7, map[string]any{"hostname": "host-a", "workload_id": "work-a"}, core.InputReported)
	observe(at, 8, a, core.InputInconsistent)
	observe(at, 5, b, core.InputReported)
	for _, bad := range []map[string]any{{"host_id": nil}, {"host_id": ""}, {"workload_id": []string{"bad"}}, {"host_id": "x", "hostname": "y"}, {"sensor_id": "loose-unbound-hint"}} {
		// Noncomparable snapshots still retain their standalone field quality.
		observe(at.Add(time.Minute), 15, bad, core.InputReported)
	}
	observe(at, 3, nil, core.InputReported)
	observe(at.Add(-time.Second), 3, a, core.InputStale)
}
