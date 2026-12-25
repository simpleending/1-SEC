package exposure

import (
	"slices"
	"testing"
	"time"
)

// An old retraction remains visible in history and in feed health. While
// current sources exist, only their clocks can invalidate current evidence.
func TestC07CurrentEvidenceFreshness(t *testing.T) {
	for _, tc := range []struct {
		name, version, otherVersion, status string
		conflict, historyOnly               bool
	}{
		{"live", "1.0.0", "1.0.0", StatusNoFix, false, false},
		{"contradictory", "1.0.0", "2.0.0", StatusReview, true, false},
		{"unknown", "not-a-version", "1.0.0", StatusUnknown, false, false},
		{"all withdrawn", "1.0.0", "1.0.0", StatusWithdrawn, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := fakeConfig("one")
			cfg.AdvisoryStaleHours = 1
			cfg.Feeds = nil
			for _, feed := range []string{"archive", "alpha", "zeta"} {
				cfg.Feeds = append(cfg.Feeds, FeedConfig{Name: feed, Authority: AuthorityVendor, Ecosystems: []string{"npm"}})
			}
			now := instant.Add(40 * time.Minute)
			m, err := Open(cfg, t.TempDir(), Options{Now: func() time.Time { return now }})
			if err != nil {
				t.Fatal(err)
			}
			defer m.Close()
			add := func(feed, version string, at time.Time, withdrawn bool) {
				t.Helper()
				item := map[string]any{"id": "TEST-PACKAGE-1", "modified": at, "affected": []any{map[string]any{"package": map[string]string{"name": "sample", "ecosystem": "npm"}, "versions": []string{version}}}}
				if withdrawn {
					item["withdrawn"] = at
				}
				doc := map[string]any{"format": SnapshotFormat, "feed": feed, "complete": true, "generated_at": at, "advisories": []any{item}}
				r, err := m.ImportAdvisories(feed, fixture(t, doc))
				if err != nil || !r.Complete || r.Records != 1 {
					t.Fatalf("fixture %s not admitted: %+v %v", feed, r, err)
				}
			}
			add("archive", "1.0.0", instant, true)
			add("alpha", "1.0.0", instant.Add(20*time.Minute), tc.historyOnly)
			add("zeta", tc.otherVersion, now, tc.historyOnly)
			if _, err := m.ImportInventory(inv(t, "one", tc.version, now)); err != nil {
				t.Fatal(err)
			}
			read := func(stale bool) Finding {
				t.Helper()
				p, err := m.Findings(Query{Asset: "node"})
				if err != nil || len(p.Items) != 1 {
					t.Fatalf("got %d findings: %v", len(p.Items), err)
				}
				f := p.Items[0]
				if f.AdvisoryStale != stale || f.Status != tc.status || f.Conflict != tc.conflict {
					t.Errorf("%s: stale=%t status=%s conflict=%t; want %t/%s/%t", now, f.AdvisoryStale, f.Status, f.Conflict, stale, tc.status, tc.conflict)
				}
				if len(f.Sources) != 3 || !slices.ContainsFunc(f.Sources, func(s Source) bool { return s.Feed == "archive" && s.Withdrawn }) {
					t.Fatal("missing historical source")
				}
				return f
			}
			f := read(false)
			_, _, stillCurrent, err := m.ExplanationEvidence("one", f.ID, f.Revision, func(feed string) bool { return feed == "alpha" })
			if err != nil || stillCurrent == nil || !stillCurrent() {
				t.Fatalf("current source lookup: %v", err)
			}
			now = instant.Add(time.Hour)
			read(false) // equality with the configured limit is not stale
			now = now.Add(time.Nanosecond)
			read(tc.historyOnly)
			if stillCurrent() != !tc.historyOnly {
				t.Error("wrong explanation validity after only the historical feed aged")
			}
			if !slices.ContainsFunc(m.Summary().Feeds, func(v FeedView) bool { return v.Name == "archive" && v.State == "stale" }) {
				t.Error("feed-level staleness disappeared")
			}
			now = instant.Add(80*time.Minute + time.Nanosecond)
			read(true) // alpha now stale; zeta still fresh
			if stillCurrent() {
				t.Error("original evidence should expire when a current source ages")
			}
		})
	}
}
