package api

import (
	"errors"
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/rs/zerolog"
)

func TestDoorRefusesBlockedAddresses(t *testing.T) {
	d := openDoor(t, core.WebDoorConfig{RefuseAddresses: []string{"blocked", "198.51.100.0/24", "2001:db8:9::/48"}, TimeLimitMS: 5000}, nil)
	d.enforcement = &core.EnforcementConfig{GlobalAllowList: []string{"198.51.100.7", "203.0.113.50"}}
	list, wrong := []string{"203.0.113.9", "2001:db8:1:2::/64", "203.0.113.50"}, error(nil)
	d.blockedNow = func() ([]string, error) { return list, wrong }
	try := func(want map[string]int) {
		t.Helper()
		for visitor, code := range want {
			if got := d.post(visitor, "/a", ""); got != code {
				t.Errorf("%s: %d, want %d", visitor, got, code)
			}
		}
		d.work.Wait()
	}
	try(map[string]int{"203.0.113.9": 403, "203.0.113.10": 200, "2001:db8:1:2:3::4": 403, "2001:db8:1:3::4": 200, "::ffff:203.0.113.9": 403, "198.51.100.200": 403, "198.51.100.7": 200, "203.0.113.50": 200, "2001:db8:9:1::1": 403, "127.0.0.1": 200})
	if d.byAddress.Load() != 5 || d.refused.Load() != 5 || len(d.events) != 4 {
		t.Errorf("%d refused, %d events", d.byAddress.Load(), len(d.events))
	}
	// An error keeps the last list, and the end of a block is seen soon.
	wrong, d.rules.read = errors.New("not known"), time.Time{}
	try(map[string]int{"203.0.113.9": 403})
	wrong, list, d.rules.read = nil, nil, time.Time{}
	try(map[string]int{"203.0.113.9": 200, "198.51.100.200": 403})

	off := openDoor(t, core.WebDoorConfig{TimeLimitMS: 5000}, nil)
	if off.blockedNow != nil || off.post("203.0.113.9", "/a", "") != 200 {
		t.Error("the door refuses addresses that nobody named")
	}
}

func TestDoorCountsTheRequestsOfEachVisitor(t *testing.T) {
	limits := []core.WebDoorLimit{{Path: "/login", Requests: 3, Per: "1m"}, {Path: "/api/*", Requests: 5, Per: "1h"}}
	d := openDoor(t, core.WebDoorConfig{Limits: limits, TimeLimitMS: 5000}, nil)
	var alerts []*core.Alert
	d.alert = func(a *core.Alert) { d.mu.Lock(); alerts = append(alerts, a); d.mu.Unlock() }
	passed := func(n int, ask func(i int) int) (count int) {
		for i := range n {
			if ask(i) == 200 {
				count++
			}
		}
		d.work.Wait()
		return count
	}
	for _, c := range []struct {
		name, visitor, page string
		want                int
	}{
		{"one page", "203.0.113.1", "/login", 3}, {"other spellings", "203.0.113.2", "", 3}, {"another page", "203.0.113.1", "/", 10}, {"a folder", "203.0.113.1", "/api/%d", 5},
		{"another visitor", "203.0.113.3", "/login", 3}, {"one IPv6 network", "2001:db8::%x", "/login", 3}, {"many IPv6 networks", "2001:db8:0:%x::1", "/login", 10}, {"nobody knows who", "", "/login", 10},
	} {
		if got := passed(10, func(i int) int {
			page, visitor := c.page, c.visitor
			if page == "" {
				page = []string{"/login", "/LOGIN", "/login/", "/login?a=1", "/./login", "//login", "/login.php", "/login;a", "/%6cogin", "/login/x"}[i]
			}
			if strings.Contains(page, "%d") {
				page = fmt.Sprintf(page, i)
			}
			if strings.Contains(visitor, "%x") {
				visitor = fmt.Sprintf(visitor, i+1)
			}
			return d.post(visitor, page, "")
		}); got != c.want {
			t.Errorf("%s: %d passed, want %d", c.name, got, c.want)
		}
	}
	if len(alerts) != 5 || len(d.events) != 5 || alerts[0].Type != limitExceeded || alerts[0].Metadata["request_id"] != d.events[0].RequestID {
		t.Errorf("%d alerts, %d events, want one for each visitor and limit", len(alerts), len(d.events))
	}
	for _, v := range d.rules.visits { // a minute later
		v.until = time.Now().Add(-time.Second)
	}
	if got := passed(5, func(int) int { return d.post("203.0.113.1", "/login", "") }); got != 3 || len(alerts) != 5 {
		t.Errorf("afterwards %d passed and there are %d alerts", got, len(alerts))
	}
	// More visitors than fit are let in and counted.
	for _, v := range d.rules.visits {
		v.until = time.Now().Add(time.Hour)
	}
	for i := len(d.rules.visits); i < maxCounted; i++ {
		d.rules.visits[fmt.Sprint(i)] = &visits{until: time.Now().Add(time.Hour)}
	}
	if got := passed(5, func(int) int { return d.post("203.0.113.77", "/login", "") }); got != 5 || d.uncounted.Load() != 5 {
		t.Errorf("%d passed, %d uncounted", got, d.uncounted.Load())
	}

	d = openDoor(t, core.WebDoorConfig{Limits: limits, TimeLimitMS: 5000}, nil)
	alerts, d.alert = nil, func(a *core.Alert) { d.mu.Lock(); alerts = append(alerts, a); d.mu.Unlock() }
	d.dryRun = func() bool { return true }
	if got := passed(10, func(int) int { return d.post("203.0.113.1", "/login", "") }); got != 10 || d.heldBack.Load() != 7 || d.byLimit.Load() != 0 || len(alerts) != 1 || !strings.Contains(alerts[0].Description, "only reports") {
		t.Errorf("dry_run: %d passed, %d held back, %d alerts", got, d.heldBack.Load(), len(alerts))
	}
	d.dryRun, d.enforcement = func() bool { return false }, &core.EnforcementConfig{GlobalAllowList: []string{"203.0.113.0/24"}}
	if got := passed(5, func(int) int { return d.post("203.0.113.1", "/login", "") }); got != 5 {
		t.Errorf("allow list: %d passed", got)
	}
}

func TestDoorFollowsTheOwnersRules(t *testing.T) {
	d := openDoor(t, core.WebDoorConfig{TimeLimitMS: 5000, Deny: []core.WebDoorDeny{
		{Path: "/internal/*"}, {Path: "/*", Methods: []string{"trace", "DELETE"}}, {Path: "/shop/*", UserAgent: "oldbot"}, {Path: "/a", Header: "X-Debug"}, {Path: "/b", Methods: []string{"POST"}, Header: "X-Mode: test"},
	}}, nil)
	for _, c := range []struct {
		page  string
		heads []string
		want  int
	}{
		{"/internal/x", nil, 403}, {"/INTERNAL", nil, 403}, {"/x/../internal/x", nil, 403}, {"/", []string{"X-Original-Url", "/internal/x"}, 403}, {"/internals", nil, 200}, {"/", nil, 200},
		{"/", []string{"X-Http-Method-Override", "DELETE"}, 403}, {"/", []string{"X-Http-Method-Override", "PUT"}, 200},
		{"/shop/a", []string{"User-Agent", "Mozilla OldBot/1"}, 403}, {"/shop/a", []string{"User-Agent", "Mozilla"}, 200}, {"/c", []string{"User-Agent", "OldBot"}, 200},
		{"/a", []string{"X-Debug", ""}, 403}, {"/a", nil, 200}, {"/b", []string{"X-Mode", "a Test"}, 403}, {"/b", []string{"X-Mode", "live"}, 200},
	} {
		if got := d.post("203.0.113.9", c.page, "", c.heads...); got != c.want {
			t.Errorf("%s %v: %d, want %d", c.page, c.heads, got, c.want)
		}
	}
	d.work.Wait()
	if len(d.events) != 5 || !slices.ContainsFunc(d.events, func(e *core.SecurityEvent) bool { return e.Details["reason"] == "entry 5 of web_door.deny" }) {
		t.Errorf("%d events", len(d.events))
	}
}

func TestDoorCountsEachSignedInPerson(t *testing.T) {
	d := openDoor(t, core.WebDoorConfig{TimeLimitMS: 5000, Limits: []core.WebDoorLimit{{Path: "/api/*", Requests: 20, Per: "1m"}, {Path: "/api/*", Requests: 3, Per: "1m", By: "cookie:sid"}, {Path: "/*", Requests: 1000, Per: "1m"}, {Path: "/me", Requests: 3, Per: "1m", By: "header:X-User"}}}, nil)
	var alerts []*core.Alert
	d.alert = func(a *core.Alert) { d.mu.Lock(); alerts = append(alerts, a); d.mu.Unlock() }
	passed := func(n int, visitor func(int) string, page string, heads ...string) (count int) {
		for i := range n {
			if d.post(visitor(i), page, "", heads...) == 200 {
				count++
			}
		}
		d.work.Wait()
		return count
	}
	office := func(int) string { return "203.0.113.1" }
	everywhere := func(i int) string { return fmt.Sprintf("198.51.100.%d", i+1) }
	secret := "s3cr3t-of-ann"
	if a, b := passed(5, office, "/api/x", "Cookie", "theme=dark; sid="+secret), passed(5, office, "/api/x", "Cookie", "sid=of-bob"); a != 3 || b != 3 {
		t.Errorf("two people at one address: %d and %d passed", a, b)
	}
	if n := passed(5, everywhere, "/api/x", "Cookie", "sid=of-eve"); n != 3 {
		t.Errorf("one person at many addresses: %d passed", n)
	}
	if n := passed(5, everywhere, "/me", "X-User", "ann"); n != 3 {
		t.Errorf("by header: %d passed", n)
	}
	if len(alerts) != 4 || !alerts[0].ObservationOnly || !strings.Contains(alerts[0].Description, "cookie sid") {
		t.Errorf("%d alerts: %+v", len(alerts), alerts)
	}
	for key := range d.rules.visits {
		if strings.Contains(key, secret) || strings.Contains(key, "bob") {
			t.Errorf("the table holds %s", key)
		}
	}
	for _, e := range d.events {
		if strings.Contains(fmt.Sprint(e), secret) || strings.Contains(fmt.Sprint(e), "bob") {
			t.Errorf("the event holds the cookie: %+v", e)
		}
	}
	// Without a cookie only the address counts, and it also stops invented names.
	if n := passed(30, func(int) string { return "203.0.113.5" }, "/api/x"); n != 20 {
		t.Errorf("without a cookie: %d passed", n)
	}
	before := len(d.rules.visits)
	invented := 0
	for i := range 40 {
		if d.post("203.0.113.6", "/api/x", "", "Cookie", fmt.Sprintf("sid=%d", i)) == 200 {
			invented++
		}
	}
	if invented != 20 || len(d.rules.visits) > before+22 {
		t.Errorf("invented names: %d passed, %d new entries", invented, len(d.rules.visits)-before)
	}
}

func TestDoorKnowsCountriesAndSizes(t *testing.T) {
	file := filepath.Join(t.TempDir(), "countries.csv")
	if err := os.WriteFile(file, []byte("198.51.100.0,198.51.100.255,CH\n203.0.113.0,203.0.113.255,KP\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	d := openDoor(t, core.WebDoorConfig{TimeLimitMS: 5000, CountryFile: file, Deny: []core.WebDoorDeny{
		{Path: "/admin/*", NotCountries: []string{"CH"}}, {Path: "/shop/*", Countries: []string{"KP"}}, {Path: "/login", LargerThanKB: 1}, {Path: "/form", LargerThanKB: 1, OrNoLength: true},
	}}, nil)
	d.enforcement = &core.EnforcementConfig{GlobalAllowList: []string{"203.0.113.50"}}
	for _, c := range []struct {
		visitor, page string
		want          int
	}{{"198.51.100.1", "/admin/a", 200}, {"203.0.113.1", "/admin/a", 403}, {"10.0.0.1", "/admin/a", 200}, {"192.0.2.1", "/admin/a", 200}, {"", "/admin/a", 200}, {"203.0.113.50", "/admin/a", 200}, {"203.0.113.1", "/shop/a", 403}, {"198.51.100.1", "/shop/a", 200}} {
		if got := d.post(c.visitor, c.page, ""); got != c.want {
			t.Errorf("%s asks for %s: %d, want %d", c.visitor, c.page, got, c.want)
		}
	}
	if days, ok := d.status().(map[string]any)["country_file_days"]; !ok || days != 0 {
		t.Errorf("age of the file: %v", days)
	}
	for _, c := range []struct {
		page, method, length, transfer string
		want                           int
	}{{"/login", "POST", "1024", "", 200}, {"/login", "POST", "1025", "", 403}, {"/login", "POST", "", "chunked", 200}, {"/other", "POST", "999999", "", 200}, {"/login", "GET", "", "", 200},
		{"/form", "POST", "0", "", 200}, {"/form", "POST", "20", "", 200}, {"/form", "POST", "", "", 403}, {"/form", "POST", "", "chunked", 403}, {"/form", "GET", "", "", 200}, {"/form", "POST", "9999", "", 403}} {
		r := httptest.NewRequest("GET", "/ask/nginx", nil)
		r.RemoteAddr = "127.0.0.1:5000"
		r.Header["X-Original-Uri"], r.Header["X-Original-Method"] = []string{c.page}, []string{c.method}
		r.Header.Set("X-Forwarded-For", "198.51.100.1")
		if c.length != "" {
			r.Header.Set("X-Original-Content-Length", c.length)
		}
		if c.transfer != "" {
			r.Header.Set("X-Original-Transfer-Encoding", c.transfer)
		}
		w := httptest.NewRecorder()
		d.ServeHTTP(w, r)
		if w.Code != c.want {
			t.Errorf("%s %s length %q %s: %d, want %d", c.method, c.page, c.length, c.transfer, w.Code, c.want)
		}
	}
	if got := d.post("198.51.100.1", "/login", strings.Repeat("a=b&", 300)); got != 403 {
		t.Errorf("a long body that the web server sends along: %d", got)
	}
	engine := testEngine()
	engine.Config.WebDoor = core.WebDoorConfig{Enabled: true, CountryFile: file + "x", Deny: []core.WebDoorDeny{{Path: "/", Countries: []string{"CH"}}}}
	if _, err := newDoor(engine, zerolog.Nop(), func(error) {}); err == nil || !strings.Contains(err.Error(), "ip_country_file") {
		t.Errorf("a missing file: %v", err)
	}
}
