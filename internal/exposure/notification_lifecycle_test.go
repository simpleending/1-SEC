package exposure

import (
	"encoding/json"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// Exercise the notification lifecycle with existing, synthetic review records.
func reviewFixture(t *testing.T, onAlert func(AlertNotice)) (*Manager, *time.Time, *state) {
	t.Helper()
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	cfg := Config{Enabled: true, Tenant: "paper", StaleAfterHours: 6, AdvisoryStaleHours: 12,
		Assets: []AssetConfig{{ID: "node-42", Kind: "device", DeviceClass: "medical"}, {ID: "node-50", Kind: "host"}},
		Feeds:  []FeedConfig{{Name: "reference", Authority: AuthorityVendor, Ecosystems: []string{"npm"}}}}
	m, err := Open(cfg, t.TempDir(), Options{Now: func() time.Time { return now }, OnAlert: onAlert})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { m.Close() })
	st := m.current.Load()
	for _, a := range cfg.Assets {
		r := &report{Asset: a.ID, ObservedAt: now, Complete: true}
		st.reports[r.key()] = r
	}
	r := st.reports[(&report{Asset: "node-42"}).key()]
	st.rows = []*row{{id: "row", key: "one", revision: "r1", asset: m.assets[r.Asset], report: r, component: Component{Name: "paper"}, result: result{status: StatusReview, severity: "low"}}}
	return m, &now, st
}

func TestReviewRestartsAfterReopenAndExpiry(t *testing.T) {
	for _, action := range []string{"snoozed", "acknowledged"} {
		t.Run(action, func(t *testing.T) {
			var calls atomic.Int32
			m, now, st := reviewFixture(t, func(AlertNotice) { calls.Add(1) })
			if m.EmitAlerts() != 1 || m.EmitAlerts() != 0 {
				t.Fatal("initial delivery")
			}
			raw, _ := json.Marshal(m.finding(st, st.rows[0], *now))
			var wire map[string]any
			if json.Unmarshal(raw, &wire) != nil || wire["device_class"] != "medical" {
				t.Error("lost device class")
			}
			change := func(state string) {
				t.Helper()
				if err := m.Decide(DecisionRequest{ID: "row", Revision: "r1", Reason: "maintenance", ExpiresAt: now.Add(time.Hour), State: state}, "operator"); err != nil {
					t.Fatal(err)
				}
			}
			change(action)
			if m.EmitAlerts() != 0 {
				t.Error("active review repeated")
			}
			change("open")
			if calls.Load() != 2 || m.EmitAlerts() != 0 {
				t.Errorf("reopen delivered %d total", calls.Load())
			}
			change(action) // No intervening timer tick before expiry.
			*now = now.Add(time.Hour)
			var wg sync.WaitGroup
			for range 20 {
				wg.Go(func() { m.EmitAlerts() })
			}
			wg.Wait()
			if calls.Load() != 3 || m.EmitAlerts() != 0 {
				t.Errorf("expiry delivered %d total", calls.Load())
			}
		})
	}
}

func TestFreshnessSeparateFromFindingHistory(t *testing.T) {
	events := []AlertNotice{}
	m, now, st := reviewFixture(t, func(n AlertNotice) { events = append(events, n) })
	first := st.rows[0]
	for i, status := range []string{StatusNotAffected, StatusRemediated, StatusNotAffected} {
		old := *first
		old.status = status
		old.key = string(rune('a' + i))
		old.id = old.key
		st.rows = append(st.rows, &old)
	}
	st.feeds["reference"] = feedState{GeneratedAt: *now, Complete: true}
	*now = now.Add(13 * time.Hour)
	for _, w := range st.rows[1:] {
		if m.status(w, *now) != w.status {
			t.Error("reopened closed record", w.key)
		}
	}
	if n := m.EmitAlerts(); n != 3 {
		t.Errorf("want two stale devices and one feed, got %d", n)
	}
	seen := map[string]int{}
	for _, n := range events {
		seen[n.AssetID]++
		if n.Advisory != "" || n.Advice.IsolationAllowed {
			t.Error("freshness is not a finding")
		}
	}
	if seen["node-42"] != 1 || seen["node-50"] != 1 || seen[""] != 1 {
		t.Errorf("wrong source counts %v", seen)
	}
	if m.EmitAlerts() != 0 {
		t.Error("repeated unchanged notices")
	}
	if err := m.Decide(DecisionRequest{ID: first.id, Revision: first.revision, Reason: "document review", ExpiresAt: now.Add(time.Hour), State: "acknowledged"}, "operator"); err != nil {
		t.Error(err)
	}
	first.report.ObservedAt = *now
	if m.EmitAlerts() != 0 {
		t.Error("recovery duplicated notices")
	}
	*now = now.Add(7 * time.Hour)
	if n := m.EmitAlerts(); n != 1 {
		t.Errorf("second stale interval delivered %d", n)
	}
}

func TestLoadOnlyRestoresState(t *testing.T) {
	var seen int
	m, now, st := reviewFixture(t, func(AlertNotice) { seen++ })
	*now = now.Add(7 * time.Hour)
	if err := m.saveInventory(st); err != nil {
		t.Fatal(err)
	}
	if err := m.load(); err != nil {
		t.Fatal(err)
	}
	if seen != 0 {
		t.Fatal("emitted while loading")
	}
	if m.EmitAlerts() != 2 || m.EmitAlerts() != 0 {
		t.Fatal("expected one delivery per stale device after loading")
	}
}

func TestV071RestoredNoticeIsSuppressedOnlyForSameState(t *testing.T) {
	var saved AlertNotice
	m, _, _ := reviewFixture(t, func(n AlertNotice) { saved = n })
	if m.EmitAlerts() != 1 {
		t.Fatal("first notification")
	}
	id, fp := saved.Receipt()
	next, _, st := reviewFixture(t, func(AlertNotice) {})
	next.RestoreNotifications(map[string]string{id: fp})
	for range 2 {
		if next.EmitAlerts() != 0 {
			t.Fatal("duplicate restored notice")
		}
	}
	st.rows[0].severity = "high"
	if next.EmitAlerts() != 1 || next.EmitAlerts() != 0 {
		t.Fatal("material change hidden")
	}
}

func TestV071StaleWithNoFindings(t *testing.T) {
	var events []AlertNotice
	m, now, st := reviewFixture(t, func(n AlertNotice) { events = append(events, n) })
	st.rows = nil
	st.feeds["reference"] = feedState{GeneratedAt: *now, Complete: true}
	extra := &report{Asset: "node-42", Label: "second", ObservedAt: *now}
	st.reports[extra.key()] = extra
	*now = now.Add(6 * time.Hour)
	if m.EmitAlerts() != 0 {
		t.Fatal("wrong expiry boundary")
	}
	*now = now.Add(time.Second)
	if m.EmitAlerts() != 2 || m.EmitAlerts() != 0 {
		t.Fatalf("missing or duplicated asset without findings %d", len(events))
	}
	*now = now.Add(6 * time.Hour)
	if m.EmitAlerts() != 1 || events[2].Kind != "advisory_stale" {
		t.Fatal("missing independent feed notice")
	}
	if s := m.Summary(); s.Open != 0 || s.Coverage.Stale != 2 {
		t.Fatal("stale evidence inflated open findings")
	}
}
func TestV071FailedReviewDoesNotClearDelivery(t *testing.T) {
	m, now, _ := reviewFixture(t, func(AlertNotice) {})
	if m.EmitAlerts() != 1 {
		t.Fatal("no initial event")
	}
	if err := m.Close(); err != nil {
		t.Fatal(err)
	}
	if err := m.Decide(DecisionRequest{ID: "row", Revision: "r1", State: "acknowledged", Reason: "review", ExpiresAt: now.Add(time.Hour)}, "operator"); err == nil {
		t.Fatal("write to closed store succeeded")
	}
	if m.EmitAlerts() != 0 {
		t.Fatal("failed review reset suppression")
	}
}

func TestV071RestoredFreshnessDistinguishesLaterReports(t *testing.T) {
	receipts := map[string]string{}
	prior, clock, state1 := reviewFixture(t, func(n AlertNotice) {
		id, fp := n.Receipt()
		receipts[id] = fp
	})
	state1.rows = nil
	state1.feeds["reference"] = feedState{GeneratedAt: *clock, Complete: true}
	*clock = clock.Add(13 * time.Hour)
	if prior.EmitAlerts() != 3 {
		t.Fatal("missing prior receipts")
	}
	var got []AlertNotice
	next, now, state2 := reviewFixture(t, func(n AlertNotice) { got = append(got, n) })
	state2.rows = nil
	// One report and the feed have been refreshed since the old notices.
	// Both then went stale again while the application was stopped.
	for _, r := range state2.reports {
		if r.Asset == "node-42" {
			r.ObservedAt = now.Add(time.Hour)
		}
	}
	state2.feeds["reference"] = feedState{GeneratedAt: now.Add(time.Hour), Complete: true}
	*now = now.Add(15 * time.Hour)
	next.RestoreNotifications(receipts)
	if next.EmitAlerts() != 2 || next.EmitAlerts() != 0 || len(got) != 2 || got[0].AssetID != "node-42" || got[1].Kind != "advisory_stale" {
		t.Fatalf("expected two new freshness episodes, got %d", len(got))
	}
}

func TestV071UpdatedVersionNotice(t *testing.T) {
	var saved AlertNotice
	m, _, st := reviewFixture(t, func(n AlertNotice) { saved = n })
	st.rows[0].component.Version = "1.0"
	if m.EmitAlerts() != 1 {
		t.Fatal("missing first notice")
	}
	id, fp := saved.Receipt()
	st.rows[0].component.Version = "1.1"
	if m.EmitAlerts() != 1 || saved.Version != "1.1" || m.EmitAlerts() != 0 {
		t.Fatal("expected a single notice for changed installed version")
	}
	n, _, next := reviewFixture(t, func(n AlertNotice) { saved = n })
	next.rows[0].component.Version = "1.1"
	n.RestoreNotifications(map[string]string{id: fp})
	if n.EmitAlerts() != 1 || n.EmitAlerts() != 0 {
		t.Fatal("old receipt suppressed the new version")
	}
	id, fp = saved.Receipt()
	same, _, snapshot := reviewFixture(t, func(AlertNotice) { t.Fatal("duplicate") })
	snapshot.rows[0].component.Version = "1.1"
	same.RestoreNotifications(map[string]string{id: fp})
	same.EmitAlerts()
}
