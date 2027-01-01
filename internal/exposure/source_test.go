package exposure

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestPublicSourceFeeds(t *testing.T) {
	now := scanDay
	files := map[string][]byte{"/npm/all.zip": npmRecords(t), "/kev": []byte(kevText)}
	d := dataServer(t, files)
	d.now = func() time.Time { return now }
	m, err := Open(Config{Enabled: true, Tenant: "t", Assets: []AssetConfig{{ID: "app", Kind: "application"}}, Feeds: []FeedConfig{
		{Name: "public", Authority: AuthorityAggregator, Source: SourceOSV}, {Name: "attacked", Authority: AuthorityExploited, Source: SourceKEV}}}, t.TempDir(), Options{Now: d.now})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	report := func(lock string) {
		t.Helper()
		now = now.Add(time.Minute)
		if _, err := m.accept(Import{Tenant: "t", Asset: "app", Format: FormatNPM, Complete: true, ObservedAt: now, Document: json.RawMessage(lock)}, "test"); err != nil {
			t.Fatal(err)
		}
	}
	affected := func() (out []string) {
		for _, r := range m.current.Load().rows {
			if r.status == StatusAffected || r.status == StatusNoFix {
				out = append(out, r.component.Name)
			}
		}
		return out
	}
	ctx := context.Background()
	m.refreshSources(ctx, d) // nothing is reported yet, so only the small list is fetched
	if _, err := d.Head("npm"); err == nil {
		t.Error("data was fetched that no report needs")
	}
	report(`{"lockfileVersion":3,"packages":{"node_modules/two":{"version":"2.0.0"}}}`)
	m.refreshSources(ctx, d)
	if got := affected(); len(got) != 1 || got[0] != "two" {
		t.Fatal(got, m.polls)
	}
	// A new package is compared with the data that is already here.
	delete(files, "/npm/all.zip")
	report(`{"lockfileVersion":3,"packages":{"node_modules/evil":{"version":"1.0.0"}}}`)
	m.refreshSources(ctx, d)
	if got := affected(); len(got) != 1 || got[0] != "evil" {
		t.Error(got, m.polls)
	}
	// A failed download keeps the findings and is shown.
	now = now.Add(25 * time.Hour)
	m.refreshSources(ctx, d)
	if got := affected(); len(got) != 1 || m.polls["public"].failures != 1 || !strings.Contains(m.polls["public"].message, "404") {
		t.Error(got, m.polls)
	}
	before := m.polls["public"].next
	m.refreshSources(ctx, d)
	if m.polls["public"].next != before {
		t.Error("the server is asked again without a pause")
	}
}

func TestSourceSettings(t *testing.T) {
	for _, c := range []struct {
		feed FeedConfig
		ok   bool
	}{
		{FeedConfig{Authority: AuthorityAggregator, Source: SourceOSV, Ecosystems: []string{"npm", "Debian"}, RefreshMinutes: 60}, true},
		{FeedConfig{Authority: AuthorityExploited, Source: SourceKEV}, true},
		{FeedConfig{Authority: AuthorityVendor, Source: SourceOSV, Ecosystems: []string{"npm"}}, false},
		{FeedConfig{Authority: AuthorityAggregator, Source: SourceKEV}, false},
		{FeedConfig{Authority: AuthorityAggregator, Source: "http://x"}, false},
		{FeedConfig{Authority: AuthorityAggregator, Source: SourceOSV, RefreshMinutes: 5}, false},
		{FeedConfig{Authority: AuthorityAggregator, Source: SourceOSV, Path: "C:\\x"}, false},
		{FeedConfig{Authority: AuthorityAggregator, Source: SourceOSV, Ecosystems: []string{"Red Hat"}}, false},
	} {
		c.feed.Name = "x"
		err := Config{Enabled: true, Tenant: "t", Feeds: []FeedConfig{c.feed}}.Validate()
		if (err == nil) != c.ok {
			t.Errorf("%+v: %v", c.feed, err)
		}
	}
}
