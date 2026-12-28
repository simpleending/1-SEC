package datapoisoning

import (
	"fmt"
	"testing"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

func revisionEvent(body string) *core.SecurityEvent {
	e := core.NewSecurityEvent("publisher", "dataset_update", core.SeverityInfo, "Weather import")
	e.ObservationOnly = true
	e.Source = "publisher"
	e.Details = map[string]any{"dataset_id": "reviews", "lineage_id": "weather-history", "source": "publisher",
		"hash": "sha256:" + contentHash(body), "record_count": 128, "observed_at": time.Now().Add(-time.Second).UTC().Format(time.RFC3339)}
	return e
}

func TestSignedRevisionSeries(t *testing.T) {
	f := newLineageFixture(t)
	prior := f.publish("1.json", f.key, manifest(1, "", "one"))
	// This test refreshes each revision explicitly. Keep the periodic watcher
	// from racing the fixture on slow filesystems. The overlap case has
	// a deterministic test below and intentionally keeps both warnings.
	g, cp := f.start(map[string]any{"require_signed": true, "check_seconds": 3600})
	if err := g.HandleEvent(revisionEvent("one")); err != nil {
		t.Fatal(err)
	}
	const n = 32
	for i := 2; i <= n+1; i++ {
		body := fmt.Sprintf("batch-%02d", i)
		file := manifest(int64(i), prior, body)
		prior = f.publish(fmt.Sprintf("%02d.json", i), f.key, file)
		if err := g.lineage.Load().update(); err != nil {
			t.Fatal(err)
		}
		if err := g.HandleEvent(revisionEvent(body)); err != nil {
			t.Fatal(err)
		}
	}
	stats := g.LineageStats()
	if stats.Verified != n+1 || stats.Unverifiable != 0 || stats.Mismatch != 0 || stats.Rollback != 0 {
		t.Fatalf("unexpected history: %+v", stats)
	}
	notices, flags := 0, 0
	for _, a := range cp.pipeline.GetAlerts(core.SeverityInfo, 128) {
		switch {
		case a.Type == "dataset_signed_revision" && a.Severity == core.SeverityInfo && a.ObservationOnly:
			notices++
		case a.Type == "data_integrity_violation" && a.Severity == core.SeverityCritical:
			flags++
		default:
			t.Fatalf("unexpected %s %s", a.Type, a.Severity)
		}
	}
	t.Logf("signed transitions=%d verified reports=%d critical=%d informational=%d", n, stats.Verified, flags, notices)
	if flags != 0 || notices != n {
		t.Fatalf("wanted %d verified changes and no critical warnings", n)
	}
}

func TestUnconfirmedRevisionsKeepWarnings(t *testing.T) {
	for _, tc := range []string{"previous incomplete", "previous unverified", "wrong publisher", "scoped", "not observation", "missing data", "event claims approval", "explicit mismatch", "unrecorded version", "changed publisher", "interrupted history", "missing state", "optional signatures", "stale snapshot", "state not saved", "last refresh failed", "unchanged digest", "reported rollback"} {
		t.Run(tc, func(t *testing.T) {
			f := newLineageFixture(t)
			first := f.publish("1.json", f.key, manifest(1, "", "one"))
			opts := map[string]any{"require_signed": tc != "optional signatures"}
			g, cp := f.start(opts)
			a, b := revisionEvent("one"), revisionEvent("two")
			if tc == "previous incomplete" {
				delete(a.Details, "observed_at")
			}
			if tc == "previous unverified" {
				a.Details["hash"] = contentHash("unconfirmed")
			}
			if err := g.HandleEvent(a); err != nil {
				t.Fatal(err)
			}
			if tc == "interrupted history" {
				gap := revisionEvent("one")
				delete(gap.Details, "record_count")
				if err := g.HandleEvent(gap); err != nil {
					t.Fatal(err)
				}
			}
			v := manifest(2, first, "two")
			if tc == "changed publisher" {
				v.Source = "another"
				b.Source = v.Source
				b.Details["source"] = v.Source
			}
			if tc == "unrecorded version" {
				v.Version = 3
			}
			f.publish("2.json", f.key, v)
			l := g.lineage.Load()
			if err := l.update(); err != nil {
				t.Fatal(err)
			}
			switch tc {
			case "wrong publisher":
				b.Source = "other"
			case "scoped":
				b.Details["tenant_id"] = "team"
			case "not observation":
				b.ObservationOnly = false
			case "missing data":
				delete(b.Details, "record_count")
			case "event claims approval":
				b.Details["expected_hash"] = b.Details["hash"]
			case "explicit mismatch":
				b.Details["expected_hash"] = contentHash("different")
			case "missing state":
				l.mu.Lock()
				l.stateFile = ""
				l.mu.Unlock()
			case "stale snapshot":
				l.mu.Lock()
				l.stats.CheckedAt = time.Now().Add(-2 * l.interval)
				l.mu.Unlock()
			case "state not saved":
				l.mu.Lock()
				l.unsaved = true
				l.mu.Unlock()
			case "last refresh failed":
				l.mu.Lock()
				l.stats.LastError = "fixture"
				l.mu.Unlock()
			case "unchanged digest":
				b = revisionEvent("one")
			case "reported rollback":
				if err := g.HandleEvent(b); err != nil {
					t.Fatal(err)
				}
				b = revisionEvent("one")
			}
			cp.pipeline.ClearAlerts()
			if err := g.HandleEvent(b); err != nil {
				t.Fatal(err)
			}
			found := false
			for _, alert := range cp.pipeline.GetAlerts(core.SeverityInfo, 32) {
				if alert.Type == "dataset_signed_revision" {
					t.Fatal("unexpected confirmed change")
				}
				if tc == "unchanged digest" || tc == "reported rollback" {
					if alert.Type == "dataset_lineage_rollback" && alert.Severity >= core.SeverityHigh {
						found = true
					}
				} else if alert.Type == "data_integrity_violation" && alert.Severity >= core.SeverityHigh {
					found = true
				}
			}
			if !found {
				t.Fatal("expected original warning")
			}
		})
	}
}

func TestSignedRevisionDuringRefresh(t *testing.T) {
	f := newLineageFixture(t)
	prior := f.publish("1.json", f.key, manifest(1, "", "one"))
	g, cp := f.start(map[string]any{"require_signed": true, "check_seconds": 3600})
	send := func(body string) {
		if err := g.HandleEvent(revisionEvent(body)); err != nil {
			t.Fatal(err)
		}
	}
	send("one")
	l := g.lineage.Load()
	for i, body := range []string{"two", "three", "four"} {
		prior = f.publish(fmt.Sprintf("%d.json", i+2), f.key, manifest(int64(i+2), prior, body))
		if err := l.update(); err != nil {
			t.Fatal(err)
		}
		if i == 0 {
			// Simulate a concurrent refresh without sleeps or actual I/O.
			func() { l.refreshing.Lock(); defer l.refreshing.Unlock(); send(body) }()
		} else {
			send(body)
		}
	}
	critical, notes := 0, 0
	for _, a := range cp.pipeline.GetAlerts(core.SeverityInfo, 16) {
		switch {
		case a.Type == "data_integrity_violation" && a.Severity == core.SeverityCritical:
			critical++
		case a.Type == "dataset_signed_revision" && a.Severity == core.SeverityInfo:
			notes++
		default:
			t.Fatalf("unexpected %s", a.Type)
		}
	}
	if critical != 2 || notes != 1 {
		t.Fatalf("refresh requires a fresh consecutive pair, critical=%d notices=%d", critical, notes)
	}
}
