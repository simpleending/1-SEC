package exposure

import (
	"encoding/json"
	"testing"
	"time"
)

func TestSafeUpgradeAgainstUnionOfRanges(t *testing.T) {
	for _, k := range []struct {
		name string
		more []rangeEvent
		want string
	}{
		{"unbounded", []rangeEvent{{"introduced", "1.0.0"}}, ""},
		{"overlapping", []rangeEvent{{"introduced", "1.0.0"}, {"fixed", "3.0.0"}}, "3.0.0"},
		{"reintroduced-at-target", []rangeEvent{{"introduced", "2.0.0"}}, ""},
		{"later-disjoint", []rangeEvent{{"introduced", "3.0.0"}}, "2.0.0"},
	} {
		t.Run(k.name, func(t *testing.T) {
			v, fix, err := evaluateRanges([][]rangeEvent{{{"introduced", "0"}, {"fixed", "2.0.0"}}, k.more}, "1.5.0", compareSemver)
			if !v || err != nil || fix != k.want {
				t.Fatalf("affected=%v fix=%q want=%q err=%v", v, fix, k.want, err)
			}
		})
	}
}

func TestCandidateMustClearOtherPublishedEvidence(t *testing.T) {
	for _, other := range []affectedPackage{
		{Ranges: [][]rangeEvent{{{"introduced", "2.0.0"}}}}, {Versions: []string{"2.0.0"}}, {Opaque: true},
	} {
		base := affectedPackage{Scope: "npm", Name: "thing", Ranges: [][]rangeEvent{{{"introduced", "0"}, {"fixed", "2.0.0"}}}}
		other.Scope, other.Name = "npm", "thing"
		ads := []Advisory{{ID: "TEST-ID", Feed: "vendor", Affected: []affectedPackage{base, other}}}
		m := newMatcher(ads, nil, []FeedConfig{{Name: "vendor", Authority: AuthorityVendor}}, nil)
		rows, err := m.matchBounded(Component{Scope: "npm", Name: "thing", Version: "1.5.0"}, 10)
		if err != nil || len(rows) != 1 || rows[0].fixed != "" {
			t.Fatalf("target not cleared: %+v, %v", rows, err)
		}
	}
}

func TestStrictSemverEvidence(t *testing.T) {
	p := affectedPackage{Scope: "npm", Name: "thing", Ranges: [][]rangeEvent{{{"introduced", "0"}, {"fixed", "2.0.0"}}}}
	a := Advisory{ID: "TEST-ID", Feed: "vendor"}
	ix := indexed{&a, &p, rankAuthority}
	for _, v := range []string{"1.2", "3.02.0", "1.2.3-alpha..x", "1.2.3-alpha.01", "1.2.3+build..x"} {
		if out := judge(ix, Component{Scope: "npm", Name: "thing"}, v); out.verdict != verdictUnknown {
			t.Errorf("invalid %q rated %v", v, out.verdict)
		}
	}
	for _, v := range []string{"1.2.3-beta.0", "1.2.3+build.01"} {
		if out := judge(ix, Component{Scope: "npm", Name: "thing"}, v); out.verdict != verdictAffected {
			t.Errorf("valid %q rated %v", v, out.verdict)
		}
	}
}
func TestStatementMetadataIsScoped(t *testing.T) {
	b := true
	for _, s := range []string{"mitigation", "under_investigation", "disputed"} {
		for _, tc := range []struct {
			ver, train string
			applies    bool
		}{{"1.0.0", "a", false}, {"3.0.0", "b", false}, {"3.0.0", "", false}, {"3.0.0", "a", true}} {
			ordinary := Advisory{Feed: "vendor", ID: "TEST-ID", Affected: []affectedPackage{{Scope: "npm", Name: "thing", Ranges: [][]rangeEvent{{{"introduced", "0"}}}}}}
			statement := Advisory{Feed: "vendor", ID: "TEST-ID", Status: s, Mitigation: "scoped", RestartRequired: &b, OwnerReview: true, Affected: []affectedPackage{{Scope: "npm", Name: "thing", Train: "a", Versions: []string{"3.0.0"}}}}
			m := newMatcher([]Advisory{ordinary, statement}, nil, []FeedConfig{{Name: "vendor", Authority: AuthorityVendor}}, nil)
			rows, err := m.matchBounded(Component{Scope: "npm", Name: "thing", Version: tc.ver, Train: tc.train}, 10)
			if err != nil || len(rows) != 1 {
				t.Fatal(err)
			}
			r := rows[0]
			if (r.mitigation != "") != tc.applies || (r.restart != nil) != tc.applies || r.ownerReview != tc.applies || r.disputed != (s == "disputed" && tc.applies) {
				t.Errorf("bad scope %v %s: %+v", tc, s, r)
			}
		}
	}
}

func TestSnoozeSurvivesFreshIdenticalReportButNotChangedAdvice(t *testing.T) {
	now := instant
	dir := t.TempDir()
	cfg := fakeConfig("one")
	m, err := Open(cfg, dir, Options{Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { m.Close() }()
	if _, e := m.ImportAdvisories("vendor", snap(t, now)); e != nil {
		t.Fatal(e)
	}
	if _, e := m.ImportInventory(inv(t, "one", "1.0.0", now)); e != nil {
		t.Fatal(e)
	}
	get := func() Finding {
		p, e := m.Findings(Query{})
		if e != nil || len(p.Items) != 1 {
			t.Fatal(e, p)
		}
		return p.Items[0]
	}
	f := get()
	if e := m.Decide(DecisionRequest{ID: f.ID, Revision: f.Revision, State: "snoozed", Reason: "Scheduled fixed version 2.0.0", ExpiresAt: now.Add(8 * time.Hour)}, "operator"); e != nil {
		t.Fatal(e)
	}
	now = now.Add(time.Hour)
	if _, e := m.ImportInventory(inv(t, "one", "1.0.0", now)); e != nil {
		t.Fatal(e)
	}
	if get().Decision == nil {
		t.Fatal("timestamp-only receipt revoked a valid snooze")
	}
	var obj map[string]any
	if e := json.Unmarshal(snap(t, now), &obj); e != nil {
		t.Fatal(e)
	}
	rr := obj["advisories"].([]any)[0].(map[string]any)["affected"].([]any)[0].(map[string]any)["ranges"].([]any)[0].(map[string]any)
	rr["events"] = []any{map[string]string{"introduced": "0"}}
	if _, e := m.ImportAdvisories("vendor", fixture(t, obj)); e != nil {
		t.Fatal(e)
	}
	v := get()
	if v.Status != StatusNoFix || v.Decision != nil || !v.ReplacedDecision || m.FleetCounts().Open != 1 {
		t.Fatal("retracted patch must reopen finding")
	}
	now = now.Add(time.Hour)
	if _, e := m.ImportAdvisories("vendor", snap(t, now)); e != nil {
		t.Fatal(e)
	}
	if v = get(); v.Decision != nil || !v.ReplacedDecision {
		t.Fatal("old snooze resurrected on rollback")
	}
	m.Close()
	m, err = Open(cfg, dir, Options{Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	if v = get(); v.Decision != nil || !v.ReplacedDecision {
		t.Fatal("old snooze resurrected on restart")
	}
}
