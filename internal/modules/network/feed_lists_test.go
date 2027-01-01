package network

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

const (
	badSum  = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"
	badCert = "0f1e2d3c4b5a69788796a5b4c3d2e1f00f1e2d3c"
	badJA3  = "72a589da586844d7f0818ce684948eea"
	badJA4  = "t13d190900_9dc949149365_97f8aa674fd9"
)

// The forms in which public lists are shared.
const mixedList = `# a list
bad.example
*.wild.example
||blocker.example^
0.0.0.0 hosts.example www.hosts.example
127.0.0.1	localhost
::1 localhost.localdomain
0.0.0.0 0.0.0.0
"2026-12-01 10:00:00","203.0.113.50","443","Botnet"
2026-12-01 10:00:00,` + badJA3 + `,2026-12-02 10:00:00,Trojan
` + badJA4 + `
2026-12-01,` + badCert + `,C&C
` + badSum + `  invoice.exe
198.51.100.0/24	7
co.uk
evil.github.io
`

func TestListsOfNamesAndChecksums(t *testing.T) {
	stix := filepath.Join(t.TempDir(), "x.json")
	writeFeed(t, stix, bundle(indicator(1, "[file:hashes.'SHA-256' = '"+strings.Repeat("ab", 32)+"']", ""), indicator(2, "[x509-certificate:hashes.'SHA-1' = '"+strings.Repeat("cd", 20)+"']", "")), time.Now())
	lists := filepath.Join(t.TempDir(), "list.txt")
	writeFeed(t, lists, mixedList, time.Now())
	const medium, high = core.SeverityMedium, core.SeverityHigh
	for name, c := range map[string]struct {
		event    *core.SecurityEvent
		severity core.Severity
		quiet    bool
	}{
		"name":                     {dnsLookup(office, "bad.example"), high, false},
		"name below it":            {dnsLookup(office, "a.b.BAD.example."), high, false},
		"star":                     {dnsLookup(office, "x.wild.example"), high, false},
		"filter list":              {dnsLookup(office, "blocker.example"), high, false},
		"hosts file":               {dnsLookup(office, "www.hosts.example"), high, false},
		"rented name":              {dnsLookup(office, "evil.github.io"), high, false},
		"without an address":       {asked("PC7", "bad.example", ""), high, false},
		"address in columns":       {flow(office, "203.0.113.50"), high, false},
		"TLS server name":          {sensorEvent("tls_handshake", office, "192.0.2.80", "server_name", "cdn.bad.example"), high, false},
		"web server name":          {sensorEvent("http_request", office, "192.0.2.80", "host", "bad.example"), high, false},
		"certificate":              {sensorEvent("tls_handshake", office, "192.0.2.80", "fingerprint", badCert), high, false},
		"JA3":                      {sensorEvent("tls_handshake", office, "192.0.2.80", "ja3", badJA3), medium, false},
		"JA4":                      {sensorEvent("tls_handshake", office, "192.0.2.80", "ja4", badJA4), medium, false},
		"file":                     {sensorEvent("network_file", office, "192.0.2.80", "hash", badSum, "sha256", badSum), high, false},
		"file from outside":        {sensorEvent("network_file", "192.0.2.80", office, "hash", badSum), medium, false},
		"STIX file":                {sensorEvent("network_file", office, "192.0.2.80", "hash", strings.Repeat("ab", 32)), high, false},
		"STIX certificate":         {sensorEvent("certificate_event", office, "192.0.2.80", "domain", "x.example", "fingerprint", strings.Repeat("cd", 20)), high, false},
		"similar name":             {dnsLookup(office, "notbad.example"), 0, true},
		"name as a part":           {dnsLookup(office, "bad.example.com"), 0, true},
		"ending of a country":      {dnsLookup(office, "shop.co.uk"), 0, true},
		"neighbour on a host":      {dnsLookup(office, "docs.github.io"), 0, true},
		"reverse lookup":           {dnsLookup(office, "50.113.0.203.in-addr.arpa"), 0, true},
		"own computer":             {dnsLookup(office, "localhost"), 0, true},
		"stranger asks a server":   {dnsLookup("192.0.2.80", "bad.example"), 0, true},
		"stranger names a server":  {sensorEvent("tls_handshake", "192.0.2.80", office, "server_name", "bad.example"), 0, true},
		"stranger writes a header": {sensorEvent("http_request", "192.0.2.80", office, "host", "bad.example"), 0, true},
		"stranger with a JA3":      {sensorEvent("tls_handshake", "192.0.2.80", office, "ja3", badJA3), 0, true},
		"other JA3":                {sensorEvent("tls_handshake", office, "192.0.2.80", "ja3", strings.Repeat("a", 32)), 0, true},
		"other file":               {sensorEvent("network_file", office, "192.0.2.80", "hash", strings.Repeat("a", 64)), 0, true},
		"port is no address":       {flow(office, "192.0.2.44"), 0, true},
		"header of the own web":    {webRequest("bad.example"), 0, true},
	} {
		g, cp, err := startWith(t, feedSettings(lists, stix))
		if err != nil {
			t.Fatal(err)
		}
		for range 3 {
			_ = g.HandleEvent(c.event)
		}
		alerts := cp.ofType("threat_feed_match")
		if c.quiet && len(alerts) != 0 || !c.quiet && (len(alerts) != 1 || alerts[0].Severity != c.severity || !alerts[0].ObservationOnly) {
			t.Errorf("%s:%s", name, list(alerts))
		}
	}
}

// webRequest is a record of the own web server, where a visitor writes the host.
func webRequest(host string) *core.SecurityEvent {
	e := core.NewSecurityEvent("collector:nginx", "http_request", core.SeverityInfo, "")
	e.SourceIP = office
	e.Details["host"] = host
	return e
}

func TestOneContactIsOneMatch(t *testing.T) {
	path := filepath.Join(t.TempDir(), "list.txt")
	writeFeed(t, path, "bad.example\n203.0.113.50\n"+badJA3+"\n", time.Now())
	g, cp, err := startWith(t, feedSettings(path))
	if err != nil {
		t.Fatal(err)
	}
	for i := range 5 {
		_ = g.HandleEvent(sensorEvent("dns_query", office, dc, "domain", fmt.Sprintf("h%d.bad.example", i), "query_type", "A"))
		_ = g.HandleEvent(sensorEvent("tls_handshake", office, fmt.Sprintf("192.0.2.%d", i), "server_name", fmt.Sprintf("h%d.bad.example", i), "ja3", badJA3))
	}
	if alerts := cp.ofType("threat_feed_match"); len(alerts) != 1 {
		t.Fatalf("name:%s", list(alerts))
	}
	_ = g.HandleEvent(sensorEvent("tls_handshake", dc, "203.0.113.50", "server_name", "bad.example", "ja3", badJA3))
	if alerts := cp.ofType("threat_feed_match"); len(alerts) != 2 {
		t.Fatalf("address and name of one connection:%s", list(alerts))
	}
}

func TestListWithAFewOtherLines(t *testing.T) {
	good := strings.Repeat("bad.example\n", 30)
	for name, c := range map[string]struct {
		text string
		bad  int // lines that are counted; -1: the list is refused
	}{
		"a few":                  {good + "hello\nhttp://x.example/a\n", 2},
		"everything as a range":  {good + "0.0.0.0/0\n::/0\n", 2},
		"a name that all use":    {good + "google.com\n", 1},
		"hostile":                {good + strings.Repeat("x", 9000) + ".example\n" + "bad\x00.example\n" + "-a.example\n", 3},
		"a page of a web server": {"<html><head>\n<title>Sign in</title>\n<p>bad.example\n</html>\n", -1},
		"half":                   {"bad.example\nhello\n", -1},
		"only common names":      {"google.com\ngithub.com\n", -1},
	} {
		f := &threatFeed{prefixes: map[netip.Prefix][]validity{}, domains: map[string][]validity{}, marks: map[string][]validity{}}
		err := f.parseList(c.text)
		if (err != nil) != (c.bad < 0) || err == nil && (f.unsupported != c.bad || f.kind != "list") {
			t.Errorf("%s: %d lines counted, %v", name, f.unsupported, err)
		}
	}
}

func FuzzFeedList(f *testing.F) {
	f.Add(mixedList)
	f.Add("1.2.3.4/33\n,,,\n||^\n*.\n0.0.0.0\n::1 x.y")
	f.Fuzz(func(t *testing.T, text string) {
		feed := &threatFeed{prefixes: map[netip.Prefix][]validity{}, domains: map[string][]validity{}, marks: map[string][]validity{}}
		_ = feed.parseList(text)
		for name := range feed.domains {
			if !strings.Contains(name, ".") || isCommonDomain(name) {
				t.Fatalf("%q gives %q", text, name)
			}
		}
	})
}

// feedServer answers over TLS on this computer.
func feedServer(t *testing.T, answer http.HandlerFunc) *httptest.Server {
	t.Helper()
	server := httptest.NewTLSServer(answer)
	t.Cleanup(server.Close)
	before := newFeedClient
	newFeedClient = func() *http.Client {
		client := before()
		client.Transport = server.Client().Transport
		return client
	}
	t.Cleanup(func() { newFeedClient = before })
	return server
}

func startDownload(t *testing.T, folder string, entry map[string]interface{}) (*Guardian, *capturingPipeline, error) {
	t.Helper()
	cp, cfg, g := makeCapturingPipeline(), core.DefaultConfig(), New()
	cfg.Bus.DataDir = folder
	cfg.Modules[ModuleName] = core.ModuleConfig{Enabled: true, Settings: map[string]interface{}{"threat_feed": map[string]interface{}{"downloads": []interface{}{entry}}}}
	err := g.Start(t.Context(), nil, cp.pipeline, cfg)
	t.Cleanup(func() { _ = g.Stop() })
	return g, cp, err
}

func until(t *testing.T, what string, done func() bool) {
	t.Helper()
	for end := time.Now().Add(10 * time.Second); !done(); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("waited for " + what)
		}
	}
}

func TestListIsDownloaded(t *testing.T) {
	var asked atomic.Int64
	server := feedServer(t, func(w http.ResponseWriter, r *http.Request) {
		if asked.Add(1); r.Header.Get("If-Modified-Since") != "" {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		fmt.Fprint(w, mixedList)
	})
	folder := t.TempDir()
	t.Setenv("FEED_ADDRESS", server.URL+"/SECRETKEY/list.txt")
	entry := map[string]interface{}{"url_env": "FEED_ADDRESS", "every_hours": 12}
	g, cp, err := startDownload(t, folder, entry)
	if err != nil {
		t.Fatal(err)
	}
	until(t, "the list", func() bool { return g.ThreatIntelStatus().Feeds[0].Active > 8 })
	_ = g.HandleEvent(dnsLookup(office, "bad.example"))
	if len(cp.ofType("threat_feed_match")) != 1 {
		t.Fatal(cp.alertTitles())
	}
	if text := fmt.Sprintf("%+v", g.ThreatIntelStatus()); strings.Contains(text, "SECRET") || !strings.Contains(text, "127.0.0.1") {
		t.Fatalf("status shows the address: %s", text)
	}
	_ = g.Stop()

	// The stored copy is enough after a restart, and it is asked for again when due.
	stored := g.ipReputation.feeds.downloads[0].path
	g, _, err = startDownload(t, folder, entry)
	if err != nil || g.ThreatIntelStatus().Feeds[0].Active < 9 {
		t.Fatal("the stored copy is not used", err)
	}
	time.Sleep(100 * time.Millisecond)
	if _ = g.Stop(); asked.Load() != 1 {
		t.Fatalf("asked %d times", asked.Load())
	}
	old := time.Now().Add(-13 * time.Hour)
	if err := os.Chtimes(stored, old, old); err != nil {
		t.Fatal(err)
	}
	g, _, _ = startDownload(t, folder, entry)
	until(t, "the second question", func() bool { return asked.Load() == 2 && g.ThreatIntelStatus().Feeds[0].Age < time.Hour })
}

func TestBadDownloadKeepsTheLastCopy(t *testing.T) {
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, "1.2.3.4\n") }))
	defer plain.Close()
	for name, answer := range map[string]http.HandlerFunc{
		"error":             func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(500) },
		"sign-in page":      func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, "<html>\n<body>please sign in\n</html>") },
		"empty":             func(http.ResponseWriter, *http.Request) {},
		"redirect to http":  func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, plain.URL, http.StatusFound) },
		"redirect for ever": func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, r.URL.Path, http.StatusFound) },
		"breaks off": func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Length", "1000")
			fmt.Fprint(w, "1.2.3.4\n")
		},
		"too large": func(w http.ResponseWriter, _ *http.Request) {
			line := []byte(strings.Repeat("# nothing\n", 1<<10))
			for range maxFeedBytes/len(line) + 2 {
				if _, err := w.Write(line); err != nil {
					return
				}
			}
		},
	} {
		server := feedServer(t, answer)
		folder := t.TempDir()
		entry := map[string]interface{}{"url": server.URL + "/SECRETKEY"}
		d, err := newFeedDownloads([]interface{}{entry}, folder)
		if err != nil {
			t.Fatal(err)
		}
		_ = os.MkdirAll(filepath.Dir(d[0].path), 0o700)
		writeFeed(t, d[0].path, "bad.example\n", time.Now().Add(-48*time.Hour))
		g, cp, err := startDownload(t, folder, entry)
		if err != nil {
			t.Fatal(name, err)
		}
		until(t, name, func() bool { return len(cp.ofType("threat_feed_download_failed")) == 1 })
		s := g.ThreatIntelStatus().Feeds[0]
		told := cp.ofType("threat_feed_download_failed")[0].Description + s.LastError
		if s.Active != 1 || s.LastError == "" || strings.Contains(told, "SECRET") {
			t.Errorf("%s: %+v %s", name, s, told)
		}
		_ = g.Stop()
		if left, _ := filepath.Glob(filepath.Join(folder, feedFolder, "*.new")); len(left) != 0 {
			t.Errorf("%s leaves %v", name, left)
		}
	}
}

func TestDownloadSettingsAreChecked(t *testing.T) {
	for name, entry := range map[string]interface{}{
		"http":       map[string]interface{}{"url": "http://lists.example/a"},
		"file":       map[string]interface{}{"url": "file:///etc/passwd"},
		"password":   map[string]interface{}{"url": "https://me:secret@lists.example/a"},
		"no address": map[string]interface{}{"every_hours": 4},
		"empty name": map[string]interface{}{"url_env": "ONESEC_TEST_NOT_SET"},
		"both":       map[string]interface{}{"url": "https://lists.example/a", "url_env": "PATH"},
		"typo":       map[string]interface{}{"url": "https://lists.example/a", "hours": 4},
		"too often":  map[string]interface{}{"url": "https://lists.example/a", "every_hours": 0},
		"text":       "https://lists.example/a",
	} {
		if _, err := newFeedDownloads([]interface{}{entry}, t.TempDir()); err == nil || strings.Contains(err.Error(), "secret") {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := newFeedDownloads([]interface{}{map[string]interface{}{"url": "https://lists.example/a"}}, ""); err == nil {
		t.Error("no data folder")
	}
}
