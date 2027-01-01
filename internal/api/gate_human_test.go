package api

import (
	"fmt"
	"net/http/httptest"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

var sumInPage = regexp.MustCompile(`sum = "([0-9a-f]{32})", until = "([0-9]+)", bits = 16;`)

// solve does what the page does in the browser.
func solve(t *testing.T, page string) string {
	t.Helper()
	parts := sumInPage.FindStringSubmatch(page)
	if parts == nil {
		t.Fatalf("no sum in the page: %.300s", page)
	}
	return answerFor(parts[1], parts[2])
}

func answerFor(sum, until string) string {
	for i := 0; ; i++ {
		if solves(sum, strconv.Itoa(i)) {
			return proofCookie + "=" + until + "." + strconv.Itoa(i)
		}
	}
}

func TestDoorAsksTheBrowserForASum(t *testing.T) {
	d := openDoor(t, core.WebDoorConfig{TimeLimitMS: 5000, HumanCheck: []core.WebDoorCheck{{Path: "/login"}}}, nil)
	rec := d.ask("caddy", "/login")
	page := rec.Body.String()
	if rec.Code != 403 || !strings.HasPrefix(rec.Header().Get("Content-Type"), "text/html") || strings.Contains(page, "{{") || !strings.Contains(page, rec.Header().Get("X-Onesec-Request")) || rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("%d %v %.200s", rec.Code, rec.Header(), page)
	}
	cookie := solve(t, page)
	until := time.Now().Add(30 * time.Minute).Unix()
	date := strconv.FormatInt(until, 10)
	old, far := time.Now().Add(-time.Second).Unix(), time.Now().Add(2*proofTime).Unix()
	for _, c := range []struct {
		name, page, cookie string
		want               int
	}{
		{"solved", "/login", cookie, 200}, {"solved, among others", "/login", "a=1; " + cookie + "; b=2", 200}, {"another page", "/", "", 200},
		{"nothing", "/login", "", 403}, {"another spelling", "/LOGIN/", "", 403}, {"no answer", "/login", proofCookie + "=" + date + ".", 403}, {"an invented one", "/login", proofCookie + "=" + date + ".1", 403},
		{"old", "/login", answerFor(d.sum("203.0.113.9", old), strconv.FormatInt(old, 10)), 403},
		{"too far ahead", "/login", answerFor(d.sum("203.0.113.9", far), strconv.FormatInt(far, 10)), 403},
		{"of another visitor", "/login", answerFor(d.sum("203.0.113.10", until), date), 403},
		{"too long", "/login", proofCookie + "=" + date + "." + strings.Repeat("1", 13), 403},
	} {
		var heads []string
		if c.cookie != "" {
			heads = []string{"Cookie", c.cookie}
		}
		if got := d.ask("traefik", c.page, heads...).Code; got != c.want {
			t.Errorf("%s: %d, want %d", c.name, got, c.want)
		}
	}
	if len(d.events) != 1 || d.events[0].Type != "web_door_refused" || d.refused.Load() != 0 || d.byCheck.Load() != 9 {
		t.Errorf("%d events, %d refused, %d checks", len(d.events), d.refused.Load(), d.byCheck.Load())
	}

	d.enforcement = &core.EnforcementConfig{GlobalAllowList: []string{"203.0.113.9"}}
	if got := d.ask("caddy", "/login").Code; got != 200 {
		t.Errorf("allow list: %d", got)
	}
	d.enforcement, d.dryRun = nil, func() bool { return true }
	if got := d.ask("caddy", "/login").Code; got != 200 || d.heldBack.Load() != 1 {
		t.Errorf("dry_run: %d, %d held back", got, d.heldBack.Load())
	}
}

func TestNginxGetsThePageInASecondStep(t *testing.T) {
	d := openDoor(t, core.WebDoorConfig{TimeLimitMS: 5000, HumanCheck: []core.WebDoorCheck{{Path: "/login"}}}, nil)
	rec := d.ask("nginx", "/login")
	number := rec.Header().Get("X-Onesec-Request")
	if rec.Code != 401 || number == "" {
		t.Fatalf("%d %q", rec.Code, number)
	}
	get := func(peer, number string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("GET", nginxCheckPage, nil)
		r.RemoteAddr = peer
		r.Header.Set("X-Forwarded-For", "203.0.113.9")
		r.Header.Set("X-Onesec-Request", number)
		rec := httptest.NewRecorder()
		d.ServeHTTP(rec, r)
		return rec
	}
	asked := d.asked.Load()
	page := get("127.0.0.1:5000", number)
	if page.Code != 403 || !strings.Contains(page.Body.String(), number) || d.asked.Load() != asked {
		t.Errorf("%d %.200s", page.Code, page.Body.String())
	}
	if got := d.ask("nginx", "/login", "Cookie", solve(t, page.Body.String())).Code; got != 200 {
		t.Errorf("solved: %d", got)
	}
	if bad := get("127.0.0.1:5000", `"><script>`); strings.Contains(bad.Body.String(), `"><script>`) {
		t.Error("the number of somebody else stands in the page")
	}
	if other := get("203.0.113.77:5000", number); other.Code != 403 || other.Body.Len() != 0 {
		t.Errorf("a stranger: %d %.100s", other.Code, other.Body.String())
	}
}

func TestDoorChecksOnlyBusyVisitors(t *testing.T) {
	d := openDoor(t, core.WebDoorConfig{TimeLimitMS: 5000, HumanCheck: []core.WebDoorCheck{{Path: "/shop/*", After: 3, Per: "1m"}}}, nil)
	try := func(visitor string, heads ...string) (codes string) {
		for i := range 5 {
			codes += fmt.Sprint(d.post(visitor, fmt.Sprintf("/shop/%d", i), "", heads...), " ")
		}
		d.work.Wait()
		return codes
	}
	until := time.Now().Add(time.Minute).Unix()
	for _, c := range []struct{ name, visitor, cookie, want string }{
		{"busy", "203.0.113.1", "", "200 200 200 403 403 "}, {"busy, solved", "203.0.113.1", answerFor(d.sum("203.0.113.1", until), strconv.FormatInt(until, 10)), "200 200 200 200 200 "},
		{"another visitor", "203.0.113.2", "", "200 200 200 403 403 "}, {"nobody knows who", "", "", "200 200 200 200 200 "},
	} {
		var heads []string
		if c.cookie != "" {
			heads = []string{"Cookie", c.cookie}
		}
		if got := try(c.visitor, heads...); got != c.want {
			t.Errorf("%s: %s, want %s", c.name, got, c.want)
		}
	}
}
