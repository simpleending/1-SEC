package injection

import (
	"context"
	"fmt"
	"testing"

	"github.com/1sec-project/1sec/internal/core"
)

func visit(method, path string, status any, agent string) *core.SecurityEvent {
	e := core.NewSecurityEvent("web", "http_request", core.SeverityInfo, "request")
	e.Source, e.SourceIP, e.UserAgent = "collector:web", "93.184.20.9", agent
	e.Details = map[string]any{"method": method, "path": path, "status_code": status}
	return e
}

func probing(t *testing.T, settings map[string]any, events ...*core.SecurityEvent) (found []*core.Alert) {
	t.Helper()
	cfg := core.DefaultConfig()
	cfg.Modules[ModuleName] = core.ModuleConfig{Enabled: true, Settings: settings}
	s, alerts := New(), newCapPipeline()
	if err := s.Start(context.Background(), nil, alerts.pipeline, cfg); err != nil {
		t.Fatal(err)
	}
	defer s.Stop()
	for _, e := range events {
		_ = s.HandleEvent(e)
	}
	for _, a := range alerts.alerts {
		if a.Type == "web_probing" || a.Type == "signin_refusals" {
			found = append(found, a)
		}
	}
	return found
}

func times(n int, make func(i int) *core.SecurityEvent) (list []*core.SecurityEvent) {
	for i := range n {
		list = append(list, make(i))
	}
	return list
}

const firefox = "Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0"

func TestSomebodyLooksForPagesThatAreNotThere(t *testing.T) {
	names := []string{"/backup.zip", "/old", "/admin.php", "/.git/config", "/api/v1/users", "/config.js"}
	missing := func(n int, status any, agent string) []*core.SecurityEvent {
		return times(n, func(i int) *core.SecurityEvent { return visit("GET", fmt.Sprint(names[i%6], "/", i), status, agent) })
	}
	for what, tc := range map[string]struct {
		events   []*core.SecurityEvent
		severity core.Severity
		kind     string
	}{
		"list of names":         {missing(40, "404", firefox), core.SeverityMedium, "web_probing"},
		"gone pages":            {missing(40, 410, firefox), core.SeverityMedium, "web_probing"},
		"a tool with its name":  {missing(40, 404.0, "gobuster/3.6"), core.SeverityHigh, "web_probing"},
		"only the name":         {missing(3, "404", "Mozilla/5.00 (Nikto/2.5.0) (Evasions:None) (Test:map_codes)"), core.SeverityLow, "web_probing"},
		"name, nothing missing": {[]*core.SecurityEvent{visit("GET", "/", "200", "sqlmap/1.8.2#stable (https://sqlmap.org)")}, core.SeverityLow, "web_probing"},
		"sign-in refused": {times(25, func(int) *core.SecurityEvent { return visit("POST", "/wp-login.php", "401", firefox) }),
			core.SeverityMedium, "signin_refusals"},
		"sign-in of an API": {times(25, func(i int) *core.SecurityEvent {
			return visit("POST", "/api/v2/login?x="+fmt.Sprint(i), "403", firefox)
		}),
			core.SeverityMedium, "signin_refusals"},
		"sign-in with a tool": {times(25, func(int) *core.SecurityEvent {
			return visit("POST", "/users/sign_in", "401", "Fuzz Faster U Fool v2.1.0")
		}), core.SeverityHigh, "signin_refusals"},
	} {
		got := probing(t, nil, tc.events...)
		var last *core.Alert
		for _, a := range got {
			if a.Type == tc.kind {
				last = a
			}
		}
		if last == nil || last.Severity != tc.severity || len(got) > 2 || len(got) == 2 && tc.severity != core.SeverityHigh {
			t.Errorf("%s: %d alerts, last %+v", what, len(got), last)
		}
	}
}

func TestOrdinaryVisitorsAreNoProbing(t *testing.T) {
	proxy := times(60, func(i int) *core.SecurityEvent { return visit("GET", fmt.Sprint("/p", i), "404", firefox) })
	for _, e := range proxy {
		e.SourceIP = "127.0.0.1" // every visitor has the address of the local proxy
	}
	unknown := times(60, func(i int) *core.SecurityEvent { return visit("GET", fmt.Sprint("/p", i), "404", firefox) })
	for _, e := range unknown {
		e.SourceIP = ""
	}
	crowd := times(200, func(i int) *core.SecurityEvent {
		e := visit("GET", fmt.Sprint("/p", i), "404", firefox)
		e.SourceIP = fmt.Sprintf("93.184.20.%d", i)
		return e
	})
	for what, events := range map[string][]*core.SecurityEvent{
		"a page with lost pictures": times(80, func(i int) *core.SecurityEvent {
			return visit("GET", fmt.Sprintf("/img/%d%s", i, []string{".png", ".webp", ".css", ".js", ".woff2", ".js.map", ".PNG?v=2"}[i%7]), "404", firefox)
		}),
		"one missing page again and again": times(200, func(i int) *core.SecurityEvent { return visit("GET", fmt.Sprint("/old?x=", i), "404", firefox) }),
		"a few old links":                  times(12, func(i int) *core.SecurityEvent { return visit("GET", fmt.Sprint("/old/", i), "404", firefox) }),
		"many pages that are there":        times(200, func(i int) *core.SecurityEvent { return visit("GET", fmt.Sprint("/p/", i), "200", firefox) }),
		"a local proxy":                    proxy,
		"nobody knows the address":         unknown,
		"many visitors":                    crowd,
		"a few wrong passwords":            times(9, func(int) *core.SecurityEvent { return visit("POST", "/login", "401", firefox) }),
		"many good sign-ins":               times(60, func(int) *core.SecurityEvent { return visit("POST", "/login", "302", firefox) }),
		"the sign-in page is opened":       times(60, func(int) *core.SecurityEvent { return visit("GET", "/login", "401", firefox) }),
		"an old key of a program":          times(60, func(int) *core.SecurityEvent { return visit("POST", "/oauth/token", "401", "okhttp/5.0") }),
		"a page about signing in":          times(60, func(i int) *core.SecurityEvent { return visit("POST", "/blog/login-tips/comments", "403", firefox) }),
		"no answer in the log":             times(60, func(i int) *core.SecurityEvent { return visit("GET", fmt.Sprint("/p/", i), nil, firefox) }),
		"the name inside another word":     {visit("GET", "/", "200", "Dirbyte-Reader/1.0 technikton")},
	} {
		if got := probing(t, nil, events...); len(got) != 0 {
			t.Errorf("%s: %s", what, got[0].Description)
		}
	}
}

func TestLimitsForProbing(t *testing.T) {
	few := times(12, func(i int) *core.SecurityEvent { return visit("GET", fmt.Sprint("/p/", i), "404", firefox) })
	if got := probing(t, map[string]any{"probe_missing_pages": 10}, few...); len(got) != 1 {
		t.Errorf("lower limit: %d alerts", len(got))
	}
	many := times(25, func(int) *core.SecurityEvent { return visit("POST", "/login", "401", firefox) })
	if got := probing(t, map[string]any{"probe_refused_signins": 1000}, many...); len(got) != 0 {
		t.Errorf("higher limit: %d alerts", len(got))
	}
	inside := times(40, func(i int) *core.SecurityEvent { return visit("GET", fmt.Sprint("/p/", i), "404", firefox) })
	for _, e := range inside {
		e.SourceIP = "10.0.0.7"
	}
	if got := probing(t, nil, inside...); len(got) != 1 || got[0].Severity != core.SeverityLow {
		t.Errorf("an address inside may be a proxy: %+v", got)
	}
}
