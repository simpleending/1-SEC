package exposureexplain

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/1sec-project/1sec/internal/exposure"
)

// ExplanationEvidence may admit a feed later than the visible source cap:
// earlier matching vendor feeds need not have been approved for this purpose.
func TestAdmittedPublicCitationSurvivesDisplayCap(t *testing.T) {
	for _, preceding := range []int{0, 7, 8, 9, 16} {
		t.Run(fmt.Sprint(preceding), func(t *testing.T) {
			f, a := finding(), publicRecord()
			selected := f.Sources[0]
			f.Sources = nil
			for i := range preceding {
				f.Sources = append(f.Sources, exposure.Source{Feed: fmt.Sprintf("other-%02d", i), Record: "different", Authority: exposure.AuthorityVendor})
			}
			f.Sources = append(f.Sources, selected, selected)
			before, _ := json.Marshal(f)
			r := &mock{p: Gemini, fn: func(context.Context, Facts) (Focus, error) { return Verify, nil }}
			out, err := Explain(context.Background(), full(), f, a, r)
			after, _ := json.Marshal(f)
			if err != nil || !out.Assisted || r.calls != 1 || string(before) != string(after) {
				t.Fatalf("explanation or immutable-finding contract failed: %+v, %v", out, err)
			}
			c := Citation{Feed: a.Feed, Record: a.ID}
			if !slices.Contains(out.Citations, c) || len(out.Citations) != min(preceding+1, 8) {
				t.Fatalf("admitted citation missing or wrong bound: %+v", out.Citations)
			}
			seen := make(map[Citation]bool)
			for _, item := range out.Citations {
				if seen[item] {
					t.Fatalf("duplicate citation: %+v", item)
				}
				seen[item] = true
			}
		})
	}
}

func TestIncompleteSourceIdentityNeverDispatches(t *testing.T) {
	for _, part := range []string{"feed", "record", "both"} {
		t.Run(part, func(t *testing.T) {
			f, a := finding(), publicRecord()
			if part != "record" {
				f.Sources[0].Feed, a.Feed = "", ""
			}
			if part != "feed" {
				f.Sources[0].Record, a.ID = "", ""
			}
			f.Sources = append(f.Sources, exposure.Source{Feed: "other", Record: "valid", Authority: exposure.AuthorityVendor})
			r := &mock{p: Gemini, fn: func(context.Context, Facts) (Focus, error) { return Verify, nil }}
			out, err := Explain(context.Background(), full(), f, a, r)
			if err != ErrReady || out.Assisted || r.calls != 0 {
				t.Fatalf("incomplete identity dispatched: calls=%d result=%+v", r.calls, out)
			}
		})
	}
}

func TestManagerAdmitsNinthFeedForExplanation(t *testing.T) {
	now := time.Date(2026, 1, 2, 12, 0, 0, 0, time.UTC)
	cfg := exposure.Config{Enabled: true, Tenant: "sample", Assets: []exposure.AssetConfig{{ID: "fixture", Kind: "host"}}}
	for i := range 9 {
		cfg.Feeds = append(cfg.Feeds, exposure.FeedConfig{Name: fmt.Sprintf("vendor-%02d", i), Authority: exposure.AuthorityVendor, Ecosystems: []string{"npm"}})
	}
	m, err := exposure.Open(cfg, t.TempDir(), exposure.Options{Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { m.Close() })
	for _, feed := range cfg.Feeds {
		snapshot := fmt.Sprintf(`{"format":%q,"feed":%q,"complete":true,"generated_at":%q,"advisories":[{"id":"TEST-FIXTURE-1","modified":%q,"summary":"Synthetic record","affected":[{"package":{"name":"sample","ecosystem":"npm"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"2.0.0"}]}]}]}]}`, exposure.SnapshotFormat, feed.Name, now.Format(time.RFC3339), now.Format(time.RFC3339))
		if _, err := m.ImportAdvisories(feed.Name, []byte(snapshot)); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := m.ImportInventory(exposure.Import{Tenant: "sample", Asset: "fixture", Format: exposure.FormatNPM, ObservedAt: now, Complete: true, Document: []byte(`{"lockfileVersion":3,"packages":{"node_modules/sample":{"version":"1.0.0"}}}`)}); err != nil {
		t.Fatal(err)
	}
	page, err := m.Findings(exposure.Query{})
	if err != nil || len(page.Items) != 1 {
		t.Fatalf("findings=%d err=%v", len(page.Items), err)
	}
	row := page.Items[0]
	permit := func(feed string) bool { return feed == "vendor-08" }
	f, a, current, err := m.ExplanationEvidence("sample", row.ID, row.Revision, permit)
	if err != nil || !current() || len(f.Sources) != 9 || f.Sources[8].Feed != a.Feed {
		t.Fatalf("unexpected source selection: %v %+v", err, f.Sources)
	}
	r := &mock{p: Gemini, fn: func(context.Context, Facts) (Focus, error) { return Verify, nil }}
	result, err := Explain(context.Background(), full(), f, a, r)
	if err != nil || !result.Assisted || r.calls != 1 {
		t.Fatal(err, result)
	}
	var permitted []Citation
	for _, c := range result.Citations {
		if permit(c.Feed) {
			permitted = append(permitted, c)
		}
	}
	if len(permitted) != 1 || permitted[0] != (Citation{Feed: a.Feed, Record: a.ID}) {
		t.Fatalf("want the admitted source after operator feed filtering; got %+v", permitted)
	}
}

func TestCurrentExplanationDoesNotCiteRetiredEvidence(t *testing.T) {
	f, a := finding(), publicRecord()
	f.Sources = append([]exposure.Source{{Feed: "retired", Record: "old", Authority: exposure.AuthorityVendor, Withdrawn: true}}, f.Sources...)
	r := &mock{p: Gemini, fn: func(context.Context, Facts) (Focus, error) { return Verify, nil }}
	out, err := Explain(context.Background(), full(), f, a, r)
	if err != nil || !out.Assisted || len(out.Citations) != 1 || out.Citations[0] != (Citation{Feed: a.Feed, Record: a.ID}) {
		t.Errorf("current citation should omit withdrawn evidence: %v %v", out.Citations, err)
	}
	now := time.Now().UTC()
	a.Withdrawn = &now
	r.calls = 0
	if out, err = Explain(context.Background(), full(), f, a, r); err != ErrReady || r.calls != 0 || out.Assisted {
		t.Errorf("withdrawn input reached provider for current finding: %d calls, %v", r.calls, err)
	}
}
