package network

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

func writeFeed(t *testing.T, path, content string, modified time.Time) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(path, modified, modified); err != nil {
		t.Fatal(err)
	}
}

func startWith(t *testing.T, settings map[string]interface{}) (*Guardian, *capturingPipeline, error) {
	t.Helper()
	cp := makeCapturingPipeline()
	cfg := core.DefaultConfig()
	cfg.Modules[ModuleName] = core.ModuleConfig{Enabled: true, Settings: settings}
	g := New()
	err := g.Start(context.Background(), nil, cp.pipeline, cfg)
	t.Cleanup(func() { _ = g.Stop() })
	return g, cp, err
}

func feedSettings(files ...interface{}) map[string]interface{} {
	return map[string]interface{}{"threat_feed": map[string]interface{}{"files": files, "check_seconds": 86400, "stale_after_hours": 24}}
}

func (cp *capturingPipeline) ofType(kind string) []*core.Alert {
	cp.mu.Lock()
	defer cp.mu.Unlock()
	var out []*core.Alert
	for _, a := range cp.alerts {
		if a.Type == kind {
			out = append(out, a)
		}
	}
	return out
}

func flow(source, dest string) *core.SecurityEvent {
	e := core.NewSecurityEvent("sensor", "network_connection", core.SeverityInfo, "flow")
	e.SourceIP, e.DestIP = source, dest
	e.Details["dest_port"] = 443
	return e
}

func dnsLookup(source, domain string) *core.SecurityEvent {
	e := core.NewSecurityEvent("sensor", "dns_query", core.SeverityInfo, "lookup")
	e.SourceIP = source
	e.Details["domain"] = domain
	return e
}

func indicator(n int, pattern, extra string) string {
	return fmt.Sprintf(`{"type":"indicator","spec_version":"2.1","id":"indicator--%d","created":"2026-01-01T00:00:00Z","modified":"2026-01-02T00:00:00Z","pattern_type":"stix","valid_from":"2026-01-01T00:00:00Z","pattern":%q%s}`, n, pattern, extra)
}

func bundle(objects ...string) string {
	return `{"type":"bundle","id":"bundle--1","objects":[` + strings.Join(objects, ",") + `]}`
}

func TestThreatFeedOffByDefault(t *testing.T) {
	g, cp, err := startWith(t, map[string]interface{}{})
	if err != nil {
		t.Fatal(err)
	}
	_ = g.HandleEvent(flow("8.8.4.4", "10.0.0.5"))
	if len(g.ThreatIntelStatus().Feeds) != 0 || len(g.SegmentCoverageStatus().Segments) != 0 || cp.count() != 0 {
		t.Fatalf("unconfigured feature changed output: %v", cp.alertTitles())
	}
}

func TestThreatFeedIPListMatches(t *testing.T) {
	path := filepath.Join(t.TempDir(), "list.txt")
	writeFeed(t, path, "\xef\xbb\xbf# header\r\n45.9.148.0/24 ; SBL1\r\n8.8.4.4\n2a00:1450::/32\n\n10.1.0.0/16\n", time.Now())
	g, cp, err := startWith(t, feedSettings(path))
	if err != nil {
		t.Fatal(err)
	}
	_ = g.HandleEvent(flow("45.9.148.77", "10.0.0.5")) // listed source
	_ = g.HandleEvent(flow("45.9.148.77", "10.0.0.5")) // repeat stays quiet
	_ = g.HandleEvent(flow("10.0.0.5", "::ffff:8.8.4.4"))
	_ = g.HandleEvent(flow("10.0.0.5", "2a00:1450:1::9"))
	_ = g.HandleEvent(flow("10.1.2.3", "10.0.0.5"))    // listed, but a private source
	_ = g.HandleEvent(flow("45.9.149.77", "10.0.0.5")) // next network, not listed
	alerts := cp.ofType("threat_feed_match")
	if len(alerts) != 4 {
		t.Fatalf("got %d matches, want 4: %v", len(alerts), cp.alertTitles())
	}
	// Only the public listed source may ever lead to a block; the others name a
	// local machine as the alert's source address.
	for i, wantAdvisory := range []bool{false, true, true, true} {
		if alerts[i].ObservationOnly != wantAdvisory || alerts[i].Severity != core.SeverityHigh {
			t.Errorf("alert %d: observation only = %v, severity %v", i, alerts[i].ObservationOnly, alerts[i].Severity)
		}
	}
	if s := g.ThreatIntelStatus(); s.Matches != 5 || s.Feeds[0].Active != 4 || s.Feeds[0].Stale || s.Feeds[0].Kind != "ip-list" {
		t.Fatalf("status %+v", s)
	}
}

func TestAdvisoryMatchDoesNotSilenceEligibleMatch(t *testing.T) {
	path := filepath.Join(t.TempDir(), "list.txt")
	writeFeed(t, path, "8.8.4.4\n", time.Now())
	g, cp, err := startWith(t, feedSettings(path))
	if err != nil {
		t.Fatal(err)
	}
	observed := flow("8.8.4.4", "10.0.0.5")
	observed.ObservationOnly = true
	_ = g.HandleEvent(observed)
	_ = g.HandleEvent(flow("8.8.4.4", "10.0.0.5"))
	alerts := cp.ofType("threat_feed_match")
	if len(alerts) != 2 || !alerts[0].ObservationOnly || alerts[1].ObservationOnly {
		t.Fatalf("lanes mixed: %v", alerts)
	}
}

func TestThreatFeedSTIX(t *testing.T) {
	path := filepath.Join(t.TempDir(), "bundle.json")
	revokedLater := strings.Replace(indicator(5, "[ipv4-addr:value = '9.9.9.9']", `,"revoked":true`), "2026-01-02", "2026-01-03", 1)
	writeFeed(t, path, bundle(
		`{"type":"malware","spec_version":"2.1","id":"malware--1","name":"x"}`,
		indicator(1, "[domain-name:value = 'Bad.Example.']", ""),
		indicator(2, "[ipv4-addr:value = '8.8.4.4']", `,"valid_until":"2026-02-01T00:00:00Z"`),
		indicator(3, "[ipv4-addr:value = '1.1.1.1' AND domain-name:value = 'two.example']", ""),
		indicator(4, "[file:hashes.MD5 = 'abc']", ""),
		revokedLater,
		indicator(5, "[ipv4-addr:value = '9.9.9.9']", ""),
		indicator(6, "[ipv4-addr:value = '0.0.0.0/0']", ""),
		indicator(7, "[ipv6-addr:value = '2606:4700::1']", ""),
		indicator(8, "[ipv4-addr:value = '4.4.4.4']", `,"valid_until":"someday"`),
	), time.Now())
	g, cp, err := startWith(t, feedSettings(path))
	if err != nil {
		t.Fatal(err)
	}
	_ = g.HandleEvent(dnsLookup("10.0.0.5", "bad.example"))
	_ = g.HandleEvent(dnsLookup("10.0.0.5", "sub.bad.example")) // equality only
	_ = g.HandleEvent(flow("10.0.0.5", "8.8.4.4"))              // expired
	_ = g.HandleEvent(flow("10.0.0.5", "1.1.1.1"))              // unsupported pattern
	_ = g.HandleEvent(flow("10.0.0.5", "9.9.9.9"))              // revoked
	_ = g.HandleEvent(flow("10.0.0.5", "4.4.4.4"))              // unreadable expiry is not "never expires"
	alerts := cp.ofType("threat_feed_match")
	if len(alerts) != 1 || !alerts[0].ObservationOnly || !strings.Contains(alerts[0].Description, "bad.example") {
		t.Fatalf("unexpected matches: %v", cp.alertTitles())
	}
	s := g.ThreatIntelStatus()
	f := s.Feeds[0]
	if f.Kind != "stix-2.1" || f.Indicators != 3 || f.Active != 2 || f.Expired != 1 || f.Unsupported != 4 || f.Revoked != 1 || s.ExpiredMatches != 1 {
		t.Fatalf("status %+v", s)
	}
}

func TestThreatFeedStale(t *testing.T) {
	for name, modified := range map[string]time.Time{"old": time.Now().Add(-25 * time.Hour), "future": time.Now().Add(48 * time.Hour)} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "list.txt")
			writeFeed(t, path, "8.8.4.4\n", modified)
			g, cp, err := startWith(t, feedSettings(path))
			if err != nil {
				t.Fatal(err)
			}
			_ = g.HandleEvent(flow("8.8.4.4", "10.0.0.5"))
			stale := cp.ofType("threat_feed_stale_match")
			if len(cp.ofType("threat_feed_match")) != 0 || len(stale) != 1 || !stale[0].ObservationOnly || stale[0].Severity != core.SeverityMedium {
				t.Fatalf("stale match was not labelled: %v", cp.alertTitles())
			}
			if s := g.ThreatIntelStatus(); !s.Feeds[0].Stale || s.StaleMatches != 1 || s.Matches != 0 {
				t.Fatalf("status %+v", s)
			}
		})
	}
}

func TestThreatFeedReload(t *testing.T) {
	path := filepath.Join(t.TempDir(), "list.txt")
	start := time.Now().Add(-time.Hour)
	writeFeed(t, path, "8.8.4.4\n", start)
	g, cp, err := startWith(t, feedSettings(path))
	if err != nil {
		t.Fatal(err)
	}
	writeFeed(t, path, "9.9.9.9\n", start.Add(time.Minute))
	g.reloadThreatFeeds()
	_ = g.HandleEvent(flow("8.8.4.4", "10.0.0.5"))
	_ = g.HandleEvent(flow("9.9.9.9", "10.0.0.5"))
	if n := len(cp.ofType("threat_feed_match")); n != 1 {
		t.Fatalf("reload was not applied, %d matches", n)
	}
	for _, bad := range []string{"not an address\n", ""} {
		writeFeed(t, path, bad, start.Add(2*time.Minute))
		g.reloadThreatFeeds()
		g.reloadThreatFeeds()
	}
	if n := len(cp.ofType("threat_feed_reload_failed")); n != 2 {
		t.Fatalf("want one report per distinct failure, got %d", n)
	}
	s := g.ThreatIntelStatus().Feeds[0]
	if s.LastError == "" || s.Indicators != 1 || !s.FileTime.Equal(g.ipReputation.feeds.feeds[0].fileTime) {
		t.Fatalf("last good copy lost: %+v", s)
	}
	_ = g.HandleEvent(flow("9.9.9.9", "10.0.0.6"))
	if n := len(cp.ofType("threat_feed_match")); n != 2 {
		t.Fatal("last good copy is not in use")
	}
	writeFeed(t, path, "7.7.7.7\n", start.Add(3*time.Minute))
	g.reloadThreatFeeds()
	if s := g.ThreatIntelStatus().Feeds[0]; s.LastError != "" {
		t.Fatalf("recovered feed still reports %q", s.LastError)
	}
}

func TestThreatFeedRejectsBadInput(t *testing.T) {
	dir := t.TempDir()
	file := func(name, content string) string {
		path := filepath.Join(dir, name)
		writeFeed(t, path, content, time.Now())
		return path
	}
	big := filepath.Join(dir, "big")
	writeFeed(t, big, "", time.Now())
	if err := os.Truncate(big, maxFeedBytes+1); err != nil {
		t.Fatal(err)
	}
	var many strings.Builder
	for i := 0; i <= maxFeedIndicators; i++ {
		fmt.Fprintf(&many, "%d.%d.%d.1\n", 11+i>>16, i>>8&255, i&255)
	}
	good := file("good", "8.8.4.4\n")
	cases := map[string]map[string]interface{}{
		"missing":       feedSettings(filepath.Join(dir, "none")),
		"folder":        feedSettings(dir),
		"oversized":     feedSettings(big),
		"too many":      feedSettings(file("many", many.String())),
		"empty":         feedSettings(file("empty", "# nothing\n")),
		"garbage":       feedSettings(file("garbage", "8.8.4.4\nhello\n")),
		"everything":    feedSettings(file("wide", "0.0.0.0/0\n")),
		"mapped wide":   feedSettings(file("mapped", "::ffff:0.0.0.0/96\n")),
		"broken json":   feedSettings(file("broken", `{"type":"bundle","objects":[`)),
		"not a bundle":  feedSettings(file("other", `{"type":"report"}`)),
		"unusable stix": feedSettings(file("unusable", bundle(indicator(1, "[file:name = 'x']", "")))),
		"no files":      feedSettings(),
		"wrong type":    feedSettings(7),
		"not a block":   {"threat_feed": good},
		"typo":          {"threat_feed": map[string]interface{}{"files": []interface{}{good}, "stale_hours": 4}},
		"bad limit":     {"threat_feed": map[string]interface{}{"files": []interface{}{good}, "stale_after_hours": 0}},
	}
	for name, settings := range cases {
		if _, _, err := startWith(t, settings); err == nil {
			t.Errorf("%s: start must fail", name)
		}
	}
	if _, _, err := startWith(t, feedSettings(good)); err != nil {
		t.Fatalf("control: %v", err)
	}
}

func segmentSettings(entries ...interface{}) map[string]interface{} {
	return map[string]interface{}{"segment_coverage": map[string]interface{}{"segments": entries, "stale_after_minutes": 30}}
}

func seg(name, cidr string) interface{} { return map[string]interface{}{"name": name, "cidr": cidr} }

func TestSegmentCoverage(t *testing.T) {
	g, cp, err := startWith(t, segmentSettings(seg("office", "10.1.0.0/16"), seg("cameras", "10.2.0.0/16"), seg("lab", "10.3.0.0/16"), seg("v6", "fd00:1::/64")))
	if err != nil {
		t.Fatal(err)
	}
	_ = g.HandleEvent(flow("10.1.0.9", "10.2.0.9")) // being contacted does not make cameras "seen"
	old := dnsLookup("10.3.0.9", "example.com")
	old.Timestamp = time.Now().Add(-2 * time.Hour) // replayed history
	_ = g.HandleEvent(old)
	observed := dnsLookup("fd00:1::5", "example.com")
	observed.ObservationOnly = true
	_ = g.HandleEvent(observed)
	_ = g.HandleEvent(flow("172.16.0.1", "10.2.0.9"))
	other := core.NewSecurityEvent("sensor", "http_request", core.SeverityInfo, "request")
	other.SourceIP = "10.2.0.9"
	_ = g.HandleEvent(other)

	s := g.SegmentCoverageStatus()
	want := []string{"seen", "not_seen", "stale", "seen"}
	for i, state := range want {
		if s.Segments[i].State != state {
			t.Errorf("%s: %s, want %s", s.Segments[i].Name, s.Segments[i].State, state)
		}
	}
	if s.Seen != 2 || s.NotSeen != 1 || s.Stale != 1 || s.OutsideEvents != 1 || s.Note == "" {
		t.Fatalf("status %+v", s)
	}
	if s.Segments[0].LastFlow.IsZero() || !s.Segments[0].LastDNS.IsZero() || s.Segments[3].LastDNS.IsZero() {
		t.Fatalf("flow and DNS times are mixed: %+v", s.Segments)
	}
	if later := g.segments.status(time.Now().Add(31 * time.Minute)); later.Stale != 3 || later.Seen != 0 {
		t.Fatalf("segments never go stale: %+v", later)
	}
	if cp.count() != 0 {
		t.Fatalf("coverage raised alerts: %v", cp.alertTitles())
	}
}

func TestSegmentCoverageFutureTimestamp(t *testing.T) {
	g, _, err := startWith(t, segmentSettings(seg("office", "10.1.0.0/16")))
	if err != nil {
		t.Fatal(err)
	}
	e := flow("10.1.0.9", "10.2.0.9")
	e.Timestamp = time.Now().Add(240 * time.Hour)
	_ = g.HandleEvent(e)
	if s := g.segments.status(time.Now().Add(time.Hour)); s.Stale != 1 {
		t.Fatalf("a future event time kept the segment current: %+v", s)
	}
}

func TestSegmentCoverageRejectsBadInput(t *testing.T) {
	many := make([]interface{}, maxSegments+1)
	for i := range many {
		many[i] = seg(fmt.Sprint(i), fmt.Sprintf("10.%d.%d.0/24", i>>8, i&255))
	}
	for name, settings := range map[string]map[string]interface{}{
		"none":           segmentSettings(),
		"too many":       segmentSettings(many...),
		"bad cidr":       segmentSettings(seg("a", "10.0.0.0")),
		"host bits":      segmentSettings(seg("a", "10.0.0.1/8")),
		"duplicate name": segmentSettings(seg("a", "10.0.0.0/24"), seg("a", "10.0.1.0/24")),
		"duplicate cidr": segmentSettings(seg("a", "10.0.0.0/24"), seg("b", "10.0.0.0/24")),
		"no name":        segmentSettings(seg(" ", "10.0.0.0/24")),
		"text":           segmentSettings("10.0.0.0/24"),
	} {
		if _, _, err := startWith(t, settings); err == nil {
			t.Errorf("%s: start must fail", name)
		}
	}
}

func TestThreatFeedWatcherReloadsWhileInUse(t *testing.T) {
	path := filepath.Join(t.TempDir(), "list.txt")
	start := time.Now().Add(-time.Hour)
	writeFeed(t, path, "8.8.4.4\n", start)
	g, _, err := startWith(t, feedSettings(path))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { g.watchThreatFeeds(ctx, 5*time.Millisecond); close(done) }()
	defer func() { cancel(); <-done }()
	writeFeed(t, path, "9.9.9.9\n7.7.7.7\n", start.Add(time.Minute))
	for deadline := time.Now().Add(20 * time.Second); g.ThreatIntelStatus().Feeds[0].Indicators != 2; {
		if time.Now().After(deadline) {
			t.Fatal("the watcher did not pick up the new file")
		}
		_ = g.HandleEvent(flow("8.8.4.4", "10.0.0.5"))
	}
}

func TestFeedsAreOfferedForFiles(t *testing.T) {
	path := filepath.Join(t.TempDir(), "bundle.json")
	now, old, gone := strings.Repeat("a1", 32), strings.Repeat("b2", 20), strings.Repeat("c3", 16)
	writeFeed(t, path, bundle(indicator(1, "[file:hashes.'SHA-256' = '"+now+"']", ""),
		indicator(2, "[file:hashes.MD5 = '"+gone+"']", `,"valid_until":"2026-01-03T00:00:00Z"`)), time.Now())
	stale := filepath.Join(t.TempDir(), "old.txt")
	writeFeed(t, stale, old+"\n", time.Now().Add(-1000*time.Hour))
	g, _, err := startWith(t, feedSettings(path, stale))
	if err != nil {
		t.Fatal(err)
	}
	feeds := core.CurrentFileFeeds()
	if feeds == nil || !feeds.HasChecksums() {
		t.Fatal("not offered")
	}
	for sum, want := range map[string]string{now: "bundle.json", old: "old.txt", gone: "", strings.Repeat("d4", 32): ""} {
		got, found := feeds.ListedFile([]string{strings.Repeat("0", 64), sum})
		if got.Feed != want || found != (want != "") || got.Stale != (want == "old.txt") {
			t.Errorf("%s: %+v", sum, got)
		}
	}
	if s := g.ThreatIntelStatus(); s.Matches != 1 || s.StaleMatches != 1 || s.ExpiredMatches != 1 {
		t.Errorf("%+v", s)
	}
	_ = g.Stop()
	for end := time.Now().Add(5 * time.Second); core.CurrentFileFeeds() == feeds && time.Now().Before(end); time.Sleep(time.Millisecond) {
	}
	if core.CurrentFileFeeds() == feeds {
		t.Error("still offered after the stop")
	}
}
