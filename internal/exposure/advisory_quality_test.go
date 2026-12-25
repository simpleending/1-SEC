package exposure

import (
	"slices"
	"testing"
	"time"
)

// These inputs use only the package's existing opt-in, fictional inventory fixture.
func TestC07ConflictingVendorStatements(t *testing.T) {
	statement := func(status string, versions ...string) map[string]any {
		return map[string]any{"id": "TEST-PACKAGE-1", "ecosystem": "npm", "package": "sample", "versions": versions, "status": status, "justification": "Synthetic vendor decision", "modified": instant}
	}
	a := statement("affected", "1.0.0", "1.1.0")
	b := statement("not_affected", "1.0.0", "1.2.0")
	for _, tc := range []struct {
		name            string
		statements      []any
		version, status string
		conflict        bool
	}{
		{"overlap", []any{a, b}, "1.0.0", StatusReview, true},
		{"reverse import", []any{b, a}, "1.0.0", StatusReview, true},
		{"single positive", []any{b, a}, "1.1.0", StatusNoFix, false},
		{"single negative", []any{a, b}, "1.2.0", StatusNotAffected, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m, err := Open(fakeConfig("one"), t.TempDir(), Options{Now: func() time.Time { return instant }})
			if err != nil {
				t.Fatal(err)
			}
			defer m.Close()
			r, err := m.ImportAdvisories("vendor", fixture(t, map[string]any{"format": SnapshotFormat, "feed": "vendor", "complete": true, "generated_at": instant, "statements": tc.statements}))
			if err != nil || r.Records != 2 || !r.Complete {
				t.Fatalf("fixture not fully admitted: %+v %v", r, err)
			}
			if _, err = m.ImportInventory(inv(t, "one", tc.version, instant)); err != nil {
				t.Fatal(err)
			}
			page, err := m.Findings(Query{Asset: "node"})
			if err != nil || len(page.Items) != 1 {
				t.Fatalf("finding count %d err=%v", len(page.Items), err)
			}
			f := page.Items[0]
			if f.Status != tc.status || f.Conflict != tc.conflict {
				t.Fatalf("status=%s conflict=%t want %s/%t", f.Status, f.Conflict, tc.status, tc.conflict)
			}
			if tc.conflict && (f.FixedVersion != "" || f.FixState != FixUnknown || f.ResolvedAt != nil || len(f.Sources) != 2) {
				t.Fatalf("conflict must preserve both sources and abstain: %+v", f)
			}
		})
	}
}

func TestC07WithdrawnRecordDoesNotDescribeActiveFinding(t *testing.T) {
	cfg := fakeConfig("one")
	cfg.Feeds = []FeedConfig{{Name: "alpha", Authority: AuthorityVendor, Ecosystems: []string{"npm"}}, {Name: "zeta", Authority: AuthorityVendor, Ecosystems: []string{"npm"}}}
	now := instant.Add(time.Hour)
	m, err := Open(cfg, t.TempDir(), Options{Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	record := func(feed, summary, severity string, withdrawn bool) {
		t.Helper()
		o := map[string]any{"id": "TEST-PACKAGE-1", "modified": now, "published": instant, "affected": []any{map[string]any{"package": map[string]string{"ecosystem": "npm", "name": "sample"}, "versions": []string{"1.0.0"}}}}
		if summary != "" {
			o["summary"] = summary
			o["database_specific"] = map[string]string{"severity": severity}
			o["references"] = []map[string]string{{"type": "ADVISORY", "url": "https://example.invalid/" + feed}}
		}
		if withdrawn {
			o["withdrawn"] = now
		}
		r, err := m.ImportAdvisories(feed, fixture(t, map[string]any{"format": SnapshotFormat, "feed": feed, "complete": true, "generated_at": now, "advisories": []any{o}}))
		if err != nil || !r.Complete || r.Records != 1 {
			t.Fatalf("fixture not fully admitted: %+v %v", r, err)
		}
	}
	record("alpha", "Retracted synthetic claim", "critical", true)
	record("zeta", "Current synthetic claim", "low", false)
	if _, err = m.ImportInventory(inv(t, "one", "1.0.0", now)); err != nil {
		t.Fatal(err)
	}
	get := func() Finding {
		t.Helper()
		page, err := m.Findings(Query{Asset: "node"})
		if err != nil || len(page.Items) != 1 {
			t.Fatalf("finding count %d err=%v", len(page.Items), err)
		}
		f := page.Items[0]
		if len(f.Sources) != 2 || !slices.ContainsFunc(f.Sources, func(s Source) bool { return s.Feed == "alpha" && s.Withdrawn }) {
			t.Fatalf("missing provenance: %+v", f.Sources)
		}
		return f
	}
	f := get()
	// The explanation for a live finding must use an allowed, non-withdrawn
	// public record. A historical source remains visible as provenance.
	_, selected, valid, e := m.ExplanationEvidence("one", f.ID, f.Revision, func(string) bool { return true })
	if e != nil || valid == nil || !valid() || selected.Feed != "zeta" || selected.Withdrawn != nil {
		t.Errorf("expected current public evidence, got %q (withdrawn: %t), error %v", selected.Feed, selected.Withdrawn != nil, e)
	}
	if _, _, _, e := m.ExplanationEvidence("one", f.ID, f.Revision, func(feed string) bool { return feed == "alpha" }); e == nil {
		t.Error("with only the retired source allowed, decline explanation of current status")
	}
	if f.Status != StatusNoFix || f.Summary != "Current synthetic claim" || f.Severity != "low" || f.URL != "https://example.invalid/zeta" {
		t.Errorf("active record must describe finding; got %q %q %q %q", f.Status, f.Summary, f.Severity, f.URL)
	}
	now = now.Add(time.Hour)
	record("zeta", "", "", false)
	f = get()
	if f.Status != StatusNoFix || f.Summary != "" || f.Severity != "unknown" || f.URL != "" {
		t.Errorf("missing active metadata must stay missing; got %q %q %q %q", f.Status, f.Summary, f.Severity, f.URL)
	}
	now = now.Add(time.Hour)
	record("zeta", "Retired second record", "low", true)
	f = get()
	_, historical, valid, e := m.ExplanationEvidence("one", f.ID, f.Revision, func(feed string) bool { return feed == "alpha" })
	if e != nil || valid == nil || !valid() || historical.Feed != "alpha" || historical.Withdrawn == nil {
		t.Errorf("all-withdrawn history lost its authorized source: %v", e)
	}
	if f.Status != StatusWithdrawn || f.Summary != "Retracted synthetic claim" || f.ResolvedAt != nil {
		t.Errorf("when all withdrawn preserve historical context, never imply repaired: %+v", f)
	}
}
