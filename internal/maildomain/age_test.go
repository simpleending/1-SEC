package maildomain

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func rdapDomain(name, events string) string {
	return fmt.Sprintf(`{"objectClassName":"domain","ldhName":%q,"events":[%s]}`, name, events)
}

func born(day string) string {
	return fmt.Sprintf(`{"eventAction":"registration","eventDate":%q}`, day)
}

// registry is IANA and a registry in one. It counts the questions by path.
func registry(t *testing.T, answers map[string]http.HandlerFunc) (*Ages, func(path string) int) {
	t.Helper()
	var mu sync.Mutex
	paths := map[string]int{}
	var server *httptest.Server
	server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		paths[r.URL.Path]++
		mu.Unlock()
		if r.URL.Path == "/dns.json" {
			fmt.Fprintf(w, `{"version":"1.0","services":[[["com","uk","xn--p1ai"],["http://plain.example/","%s/r"]],[["kg"],["http://plain.example/"]]]}`, server.URL)
			return
		}
		if answer := answers[strings.TrimPrefix(r.URL.Path, "/r/domain/")]; answer != nil {
			answer(w, r)
			return
		}
		http.NotFound(w, r)
	}))
	t.Cleanup(server.Close)
	a := newAges(server.URL+"/dns.json", netip.Addr.IsLoopback)
	a.client.Transport.(*http.Transport).TLSClientConfig = server.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
	return a, func(path string) int {
		mu.Lock()
		defer mu.Unlock()
		return paths[path]
	}
}

func says(text string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, text) }
}

func TestAgeOfDomains(t *testing.T) {
	a, asked := registry(t, map[string]http.HandlerFunc{
		"shop.com":              says(rdapDomain("SHOP.COM", born("2020-02-03T04:05:06Z"))),
		"shop.co.uk":            says(rdapDomain("shop.co.uk.", born("2021-02-03"))),
		"again.com":             says(rdapDomain("again.com", born("1999-01-01T00:00:00Z")+`,{"eventAction":"reregistration","eventDate":"2026-12-01T00:00:00Z"}`)),
		"xn--e1afmkfd.xn--p1ai": says(rdapDomain("xn--e1afmkfd.xn--p1ai", born("2015-05-05T10:00:00+03:00"))),
		"other.com":             says(rdapDomain("else.com", born("2020-02-03T04:05:06Z"))),
		"undated.com":           says(rdapDomain("undated.com", `{"eventAction":"expiration","eventDate":"2030-01-01T00:00:00Z"}`)),
		"later.com":             says(rdapDomain("later.com", born("2999-01-01T00:00:00Z"))),
		"odd.com":               says(rdapDomain("odd.com", born("yesterday"))),
		"page.com":              says("<html>"),
		"large.com":             says(strings.Repeat(" ", rdapAnswer+1)),
		"plain.com": func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "http://127.0.0.1/", http.StatusFound)
		},
		"moved.com": func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "/r/domain/shop.com", http.StatusFound)
		},
		"loop.com":      func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, r.URL.Path, http.StatusFound) },
		"forbidden.com": func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusForbidden) },
	})
	for _, tc := range []struct{ host, name, day, err string }{
		{"Mail.Shop.com.", "shop.com", "2020-02-03", ""},
		{"www.shop.co.uk", "shop.co.uk", "2021-02-03", ""},
		{"again.com", "again.com", "2026-12-01", ""},
		{"пример.рф", "xn--e1afmkfd.xn--p1ai", "2015-05-05", ""},
		{"other.com", "", "", "another name"},
		{"moved.com", "", "", "another name"},
		{"undated.com", "", "", "no day"},
		{"later.com", "", "", "future"},
		{"odd.com", "", "", "no day"},
		{"page.com", "", "", "cannot be read"},
		{"forbidden.com", "", "", "status 403"},
		{"missing.com", "", "", "does not know"},
		{"name.kg", "", "", "no RDAP"},
		{"name.test", "", "", "no RDAP"},
		{"shop.myshopify.com", "", "", "not a name"},
		{"myshopify.com", "", "", "not a name"},
		{"localhost", "", "", "not a name"},
		{"192.0.2.7", "", "", "no RDAP"},
		{"a/../../dns.json?x=.com", "", "", "not a name"},
		{"a%2fb.com", "", "", "not a name"},
		{strings.Repeat("a", 64) + ".com", "", "", "not a name"},
		{strings.Repeat("a.", 200) + "com", "", "", "not a name"},
		{"", "", "", "not a name"},
	} {
		name, at, err := a.Registered(t.Context(), tc.host)
		if tc.err != "" {
			if err == nil || !strings.Contains(err.Error(), tc.err) || !at.IsZero() {
				t.Errorf("%q: %v %v, want %q", tc.host, at, err, tc.err)
			}
		} else if err != nil || name != tc.name || at.Format(time.DateOnly) != tc.day {
			t.Errorf("%q: %s %v %v", tc.host, name, at, err)
		}
	}
	for _, host := range []string{"plain.com", "loop.com", "large.com"} { // each of them pauses the server
		clear(a.pauses)
		if _, _, err := a.Registered(t.Context(), host); err == nil {
			t.Error(host)
		}
	}
	before := asked("/r/domain/shop.com")
	if _, _, err := a.Registered(t.Context(), "shop.com"); err != nil || asked("/r/domain/shop.com") != before {
		t.Errorf("asked again: %v", err)
	}
	if asked("/dns.json") != 1 {
		t.Errorf("the list was fetched %d times", asked("/dns.json"))
	}
}

func TestAgeQuestionsAreBounded(t *testing.T) {
	now := time.Date(2027, 1, 2, 3, 4, 5, 0, time.UTC)
	var busy atomic.Bool
	busy.Store(true)
	a, asked := registry(t, map[string]http.HandlerFunc{"busy.com": func(w http.ResponseWriter, _ *http.Request) {
		if busy.Load() {
			w.Header().Set("Retry-After", "3600")
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		fmt.Fprint(w, rdapDomain("busy.com", born("2020-01-01T00:00:00Z")))
	}})
	a.now = func() time.Time { return now }
	if _, _, err := a.Registered(t.Context(), "busy.com"); err == nil {
		t.Fatal("status 429 is an answer")
	}
	busy.Store(false)
	now = now.Add(30 * time.Minute)
	if _, _, err := a.Registered(t.Context(), "busy.com"); err != errPause || asked("/r/domain/busy.com") != 1 {
		t.Errorf("the pause is ignored: %v", err)
	}
	now = now.Add(31 * time.Minute)
	if _, _, err := a.Registered(t.Context(), "busy.com"); err != nil {
		t.Error(err)
	}
	var last error
	for i := range rdapPerHour {
		_, _, last = a.Registered(t.Context(), fmt.Sprintf("n%d.com", i))
	}
	if last != errManyAges {
		t.Error(last)
	}
	if s := a.Stats(); s.Asked != rdapPerHour+1 || s.Held != 2 {
		t.Errorf("%+v", s)
	}
	now = now.Add(time.Hour)
	if _, _, err := a.Registered(t.Context(), "later.com"); err == nil || err == errManyAges {
		t.Error(err)
	}
}

func TestAgeAsksOnlyPublicAddresses(t *testing.T) {
	for text, want := range map[string]bool{
		"8.8.8.8": true, "2606:4700::1111": true, "64:ff9b::808:808": true,
		"127.0.0.1": false, "10.1.2.3": false, "169.254.169.254": false, "100.64.0.1": false, "0.0.0.0": false, "255.255.255.255": false,
		"198.18.0.1": false, "::1": false, "fe80::1": false, "fd00::1": false, "64:ff9b::a00:1": false, "2002:7f00:1::": false, "224.0.0.1": false,
	} {
		if publicOnly(netip.MustParseAddr(text)) != want {
			t.Error(text)
		}
	}
	a, asked := registry(t, nil)
	guarded := newAges(a.list, publicOnly)
	if _, _, err := guarded.Registered(t.Context(), "shop.com"); err == nil || asked("/dns.json") != 0 {
		t.Errorf("a private address was asked: %v", err)
	}
}

func TestAgeInTheReport(t *testing.T) {
	a, _ := registry(t, map[string]http.HandlerFunc{
		"old.com": says(rdapDomain("old.com", born("2001-01-01T00:00:00Z"))),
		"new.com": says(rdapDomain("new.com", born(time.Now().Add(-50*time.Hour).UTC().Format(time.RFC3339)))),
	})
	for name, want := range map[string]string{"old.com": Good, "new.com": Note, "none.com": Unknown} {
		r := Check(t.Context(), &zone{}, name, Options{SkipLookAlikes: true, Ages: a})
		if f := r.Findings[0]; f.About != "AGE" || f.Level != want {
			t.Errorf("%s: %+v", name, f)
		}
	}
	if r := Check(t.Context(), &zone{}, "old.com", Options{SkipLookAlikes: true}); answer(r, "AGE") != "" {
		t.Error("the age was asked for without the option")
	}
}
