package exposure

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func reviewManager(t *testing.T, ecosystem string, now *time.Time) *Manager {
	t.Helper()
	cfg := fakeConfig("one")
	cfg.Feeds[0].Ecosystems = []string{ecosystem}
	cfg.Assets = append(cfg.Assets, AssetConfig{ID: "app", Kind: "application"})
	m, err := Open(cfg, t.TempDir(), Options{Now: func() time.Time { return *now }})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { m.Close() })
	return m
}

func reviewFeed(t *testing.T, m *Manager, at time.Time, complete bool, affected ...any) Receipt {
	t.Helper()
	if affected == nil {
		affected = []any{}
	}
	r, err := m.ImportAdvisories("vendor", fixture(t, map[string]any{"format": SnapshotFormat, "feed": "vendor", "complete": complete, "generated_at": at,
		"advisories": []any{map[string]any{"id": "X-1", "modified": at, "affected": affected}}}))
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func reviewRange(ecosystem, name, fixed string) map[string]any {
	return map[string]any{"package": map[string]string{"ecosystem": ecosystem, "name": name},
		"ranges": []any{map[string]any{"type": "ECOSYSTEM", "events": []map[string]string{{"introduced": "0"}, {"fixed": fixed}}}}}
}

func reviewText(t *testing.T, s string) json.RawMessage { return fixture(t, s) }

func reviewStatus(t *testing.T, m *Manager) string {
	t.Helper()
	p, err := m.Findings(Query{})
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Items) == 0 {
		return ""
	}
	return p.Items[0].Status
}

func TestPublishedReleaseNamesAreUnderstood(t *testing.T) {
	for name, want := range map[string]string{
		"Ubuntu:22.04:LTS": "ubuntu:22.04", "Ubuntu:22.04": "ubuntu:22.04", "Ubuntu:22.04:Pro": "", "Ubuntu:Pro:22.04:LTS": "",
		"Red Hat:enterprise_linux:9::baseos": "rhel:9", "Red Hat:enterprise_linux:9": "rhel:9", "Red Hat:rhel_eus:9.2::baseos": "",
	} {
		if got := advisoryScope(name); got != want {
			t.Errorf("%s is %q, want %q", name, got, want)
		}
	}
	now := instant
	m := reviewManager(t, "Ubuntu", &now)
	r := reviewFeed(t, m, now, true, reviewRange("Ubuntu:22.04:LTS", "openssl", "3.0.2-0ubuntu1.18"), reviewRange("Ubuntu:22.04:Pro", "openssl", "9"))
	if r.Unsupported != 1 {
		t.Errorf("a record with a package that is left out is not counted: %+v", r)
	}
	if _, err := m.ImportInventory(Import{Tenant: "one", Asset: "node", Format: FormatDpkg, OS: "ubuntu", OSVersion: "22.04", ObservedAt: now, Complete: true,
		Document: reviewText(t, "Package: openssl\nStatus: install ok installed\nArchitecture: amd64\nVersion: 3.0.2-0ubuntu1.1\n\n")}); err != nil {
		t.Fatal(err)
	}
	if got := reviewStatus(t, m); got != StatusAffected {
		t.Fatalf("openssl is %q", got)
	}
}

func TestListedVersionInAnotherSpelling(t *testing.T) {
	bom := `{"bomFormat":"CycloneDX","specVersion":"1.5","components":[{"type":"library","name":"b","purl":"`
	for _, c := range []struct{ ecosystem, format, doc, name, listed, want string }{
		{"PyPI", FormatPip, "bad==1.0\n", "bad", "1.0.0", StatusNoFix},
		{"PyPI", FormatPip, "bad==1.0RC1\n", "bad", "1.0rc1", StatusNoFix},
		{"PyPI", FormatPip, "bad==1.1\n", "bad", "1.0.0", "not_affected"},
		{"Packagist", FormatComposer, `{"packages":[{"name":"bad/pkg","version":"v1.2.0"}]}`, "bad/pkg", "1.2.0", StatusNoFix},
		{"NuGet", FormatCycloneDX, bom + `pkg:nuget/Bad@1.0.0-Beta"}]}`, "Bad", "1.0.0-beta", StatusNoFix},
		{"Go", FormatCycloneDX, bom + `pkg:golang/example.test/bad@v1.2.0"}]}`, "example.test/Bad", "1.2.0", StatusNoFix},
	} {
		now := instant
		m := reviewManager(t, c.ecosystem, &now)
		reviewFeed(t, m, now, true, map[string]any{"package": map[string]string{"ecosystem": c.ecosystem, "name": c.name}, "versions": []string{c.listed}})
		doc := json.RawMessage(c.doc)
		if c.format == FormatPip {
			doc = reviewText(t, c.doc)
		}
		if _, err := m.ImportInventory(Import{Tenant: "one", Asset: "app", Format: c.format, ObservedAt: now, Complete: true, Document: doc}); err != nil {
			t.Fatal(err)
		}
		if got := reviewStatus(t, m); got != c.want {
			t.Errorf("%s %q against %s is %q, want %q", c.ecosystem, c.doc, c.listed, got, c.want)
		}
	}
	// A statement that something is safe counts only for the exact version.
	if e := judge(indexed{advisory: &Advisory{Status: "not_affected", Justification: "x"}, pkg: &affectedPackage{Versions: []string{"1.0"}}}, Component{Scope: "pypi"}, "1.0.0"); e.verdict == verdictClear {
		t.Error("a statement about another spelling cleared the version")
	}
}

func TestReportFromAWrongClockCanBeReplaced(t *testing.T) {
	now := instant.AddDate(4, 0, 0)
	m := reviewManager(t, "npm", &now)
	if _, err := m.ImportInventory(inv(t, "one", "2.0.0", now)); err != nil {
		t.Fatal(err)
	}
	reviewFeed(t, m, now, true, reviewRange("npm", "sample", "2.0.0"))
	now = instant
	if s := m.Summary(); s.Coverage.Stale != 1 || s.Feeds[0].State != "stale" {
		t.Errorf("data from the future looks current: %+v %+v", s.Coverage, s.Feeds[0])
	}
	reviewFeed(t, m, now, true, reviewRange("npm", "sample", "2.0.0"))
	if _, err := m.ImportInventory(inv(t, "one", "1.0.0", now)); err != nil {
		t.Fatal(err)
	}
	if got := reviewStatus(t, m); got != StatusAffected {
		t.Fatalf("status is %q", got)
	}
	if _, err := m.ImportInventory(inv(t, "one", "2.0.0", now.Add(-time.Hour))); err == nil {
		t.Fatal("an older report replaced a newer one")
	}
}

func TestPipCommentEndsWithItsLine(t *testing.T) {
	v := &inventory{}
	if err := v.pip("# from C:\\proj\\\nsample==1.0.0\nother==2.0 \\\n    --hash=sha256:00\n"); err != nil {
		t.Fatal(err)
	}
	if len(v.components) != 2 {
		t.Fatalf("%+v", v.components)
	}
}

func TestRangeEventsAtOneVersionAndGemPlatforms(t *testing.T) {
	npm := comparerFor("npm")
	for _, events := range [][]rangeEvent{
		{{"introduced", "1.0.0"}, {"last_affected", "1.0.0"}}, {{"last_affected", "1.0.0"}, {"introduced", "1.0.0"}},
	} {
		if in, _, err := evaluateRanges([][]rangeEvent{events}, "3.0.0", npm); err != nil || in {
			t.Errorf("%v reaches 3.0.0", events)
		}
		if in, _, err := evaluateRanges([][]rangeEvent{events}, "1.0.0", npm); err != nil || !in {
			t.Errorf("%v misses 1.0.0", events)
		}
	}
	for _, events := range [][]rangeEvent{
		{{"introduced", "0"}, {"fixed", "1.0.0"}, {"introduced", "1.0.0"}, {"fixed", "2.0.0"}}, {{"introduced", "0"}, {"introduced", "1.0.0"}, {"fixed", "1.0.0"}, {"fixed", "2.0.0"}},
	} {
		if in, fixed, err := evaluateRanges([][]rangeEvent{events}, "1.5.0", npm); err != nil || !in || fixed != "2.0.0" {
			t.Errorf("%v: %v %q %v", events, in, fixed, err)
		}
	}
	for _, v := range []string{"1.16.0-java", "1.16.0-arm64-darwin", "1.16.0-x86_64-linux", "1.16.0-x86_64-linux-gnu", "1.16.0-x64-mingw-ucrt"} {
		if n, err := compareGem(v, "1.16.0"); err != nil || n != 0 {
			t.Errorf("%s: %d %v", v, n, err)
		}
	}
	if n, err := compareGem("1.16.0.rc1", "1.16.0"); err != nil || n >= 0 {
		t.Errorf("a release candidate is not older: %d %v", n, err)
	}
}

func TestCorrectedRecordStopsAccusing(t *testing.T) {
	now := instant
	m := reviewManager(t, "npm", &now)
	if _, err := m.ImportInventory(inv(t, "one", "1.0.0", now)); err != nil {
		t.Fatal(err)
	}
	reviewFeed(t, m, now, false, reviewRange("npm", "sample", "2.0.0"))
	if got := reviewStatus(t, m); got != StatusAffected {
		t.Fatalf("status is %q", got)
	}
	now = now.Add(time.Hour)
	reviewFeed(t, m, now, false) // the vendor took the package out of the record
	if got := reviewStatus(t, m); got == StatusAffected {
		t.Fatal("a package the vendor removed is still reported")
	}
}

func TestDashboardDoesNotWaitForAnImport(t *testing.T) {
	now := instant
	m := reviewManager(t, "npm", &now)
	reviewFeed(t, m, now, true, reviewRange("npm", "sample", "2.0.0"))
	m.mu.Lock() // an import is running
	defer m.mu.Unlock()
	done := make(chan Summary, 1)
	go func() {
		s := m.Summary()
		_, _, _, _ = m.ExplanationEvidence("one", "x", "x", func(string) bool { return true })
		done <- s
	}()
	select {
	case s := <-done:
		if s.Feeds[0].Records != 1 {
			t.Fatalf("%+v", s.Feeds[0])
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the summary waits for the import")
	}
}

// A failed import may already have ended a review on disk. Memory must agree.
func TestReviewIsTheSameAfterAFailedImport(t *testing.T) {
	for _, file := range []string{"inventory.json", "advisories.json"} {
		now := instant
		dir := t.TempDir()
		opt := Options{Now: func() time.Time { return now }}
		m, err := Open(fakeConfig("one"), dir, opt)
		if err != nil {
			t.Fatal(err)
		}
		feed := func(fixed string) error {
			_, err := m.ImportAdvisories("vendor", fixture(t, map[string]any{"format": SnapshotFormat, "feed": "vendor", "complete": true, "generated_at": now,
				"advisories": []any{map[string]any{"id": "X-1", "modified": now, "affected": []any{reviewRange("npm", "sample", fixed)}}}}))
			return err
		}
		if err := feed("2.0.0"); err != nil {
			t.Fatal(err)
		}
		if _, err = m.ImportInventory(inv(t, "one", "1.0.0", now)); err != nil {
			t.Fatal(err)
		}
		p, _ := m.Findings(Query{})
		if err = m.Decide(DecisionRequest{ID: p.Items[0].ID, Revision: p.Items[0].Revision, State: "acknowledged", Reason: "reviewed by owner", ExpiresAt: now.Add(48 * time.Hour)}, "owner"); err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(dir, file)
		saved, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if os.Remove(path) != nil || os.MkdirAll(filepath.Join(path, "x"), 0o700) != nil {
			t.Fatal("could not break the file")
		}
		now = now.Add(time.Hour)
		if file == "inventory.json" {
			_, err = m.ImportInventory(inv(t, "one", "1.1.0", now))
		} else {
			err = feed("3.0.0")
		}
		if err == nil {
			t.Fatalf("%s: the write did not fail", file)
		}
		p, _ = m.Findings(Query{})
		before := p.Items[0].Decision
		m.Close()
		if os.RemoveAll(path) != nil || os.WriteFile(path, saved, 0o600) != nil {
			t.Fatal("could not restore the file")
		}
		if m, err = Open(fakeConfig("one"), dir, opt); err != nil {
			t.Fatal(err)
		}
		p, _ = m.Findings(Query{})
		after := p.Items[0].Decision
		m.Close()
		if string(fixture(t, before)) != string(fixture(t, after)) {
			t.Errorf("%s: review was %+v, after a restart %+v", file, before, after)
		}
	}
}

func TestRangeThatStartsAndEndsInOneVersion(t *testing.T) {
	for _, c := range []struct {
		events  []rangeEvent
		version string
		want    bool
	}{
		{[]rangeEvent{{"introduced", "1.0.0"}, {"fixed", "1.0.0"}}, "2.0.0", false}, // nothing is in it
		{[]rangeEvent{{"fixed", "1.0.0"}, {"introduced", "1.0.0"}}, "1.0.0", false},
		{[]rangeEvent{{"introduced", "0"}, {"fixed", "0"}}, "2.0.0", false},
		{[]rangeEvent{{"introduced", "0"}, {"fixed", "1.0.0"}, {"introduced", "1.0.0"}, {"fixed", "2.0.0"}}, "1.0.0", true}, // two that touch
		{[]rangeEvent{{"introduced", "0"}, {"fixed", "1.0.0"}, {"introduced", "1.0.0"}, {"fixed", "2.0.0"}}, "2.0.0", false},
		{[]rangeEvent{{"introduced", "1.0.0"}, {"last_affected", "1.0.0"}}, "1.0.0", true},
		{[]rangeEvent{{"introduced", "1.0.0"}, {"last_affected", "1.0.0"}}, "1.0.1", false},
	} {
		got, _, err := evaluateRanges([][]rangeEvent{c.events}, c.version, compareSemver)
		if err != nil || got != c.want {
			t.Errorf("%v at %s: affected %v, %v", c.events, c.version, got, err)
		}
	}
}
