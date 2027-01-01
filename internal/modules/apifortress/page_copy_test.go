package apifortress

import (
	"fmt"
	"strings"
	"testing"

	"github.com/1sec-project/1sec/internal/core"
)

func pageCopySettings(hosts, files []any) map[string]any {
	return map[string]any{"sign_in_page": map[string]any{"hosts": hosts, "files": files}}
}

func TestCopyHost(t *testing.T) {
	p, err := readPageCopies(pageCopySettings([]any{"login.example.com", "*.corp-one.example", "Partner.Example."}, []any{"/static/login.css", "/static/login.*.js"}))
	if err != nil {
		t.Fatal(err)
	}
	const css = "/static/login.css"
	for _, c := range []struct{ path, referer, want string }{
		{css, "https://login-example.evil.example/", "login-example.evil.example"},
		{css + "?v=3", "http://Evil.Example:8443/a/b.html", "evil.example"},
		{"/static/login.3fa9.js", "https://evil.example", "evil.example"},
		{"/static//./login.css", "https://evil.example/", "evil.example"},
		{css, "https://203.0.113.9/x", "203.0.113.9"},
		{css, "https://login.example.com.evil.example/", "login.example.com.evil.example"},
		{css, "https://corp-one.example/", "corp-one.example"},
		{css, "https://other--name.translate.goog/", "other--name.translate.goog"},
		{css, "https://login.example.com/signin", ""},
		{css, "https://partner.example./", ""},
		{css, "https://a.b.corp-one.example/", ""},
		{css, "https://login-example-com.translate.goog/signin", ""},
		{css, "https://www-corp--one-example.translate.goog/", ""},
		{css, "https://web.archive.org/web/2026/https://login.example.com/", ""},
		{css, "http://localhost:3000/", ""},
		{css, "http://192.168.1.4/", ""},
		{css, "http://[::1]/", ""},
		{css, "android-app://com.mail/", ""},
		{css, "-", ""},
		{css, "", ""},
		{css, "https://a b.example/", ""},
		{"/static/other.css", "https://evil.example/", ""},
		{"/static/login.a/b.js", "https://evil.example/", ""},
	} {
		if got := p.copyHost(c.path, c.referer); got != c.want {
			t.Errorf("%s from %q is %q, not %q", c.path, c.referer, got, c.want)
		}
	}
}

func TestSignInPageSettings(t *testing.T) {
	if p, err := readPageCopies(nil); p != nil || err != nil {
		t.Error(p, err)
	}
	host, file := []any{"login.example.com"}, []any{"/login.css"}
	for name, bad := range map[string]any{
		"no map":         "login.example.com",
		"no hosts":       map[string]any{"files": file},
		"no files":       map[string]any{"hosts": host},
		"empty":          map[string]any{"hosts": []any{}, "files": file},
		"other name":     map[string]any{"hosts": host, "files": file, "paths": file},
		"address":        map[string]any{"hosts": []any{"https://login.example.com"}, "files": file},
		"star in middle": map[string]any{"hosts": []any{"login.*.com"}, "files": file},
		"no path":        map[string]any{"hosts": host, "files": []any{"login.css"}},
		"every file":     map[string]any{"hosts": host, "files": []any{"/static/*.*"}},
		"root":           map[string]any{"hosts": host, "files": []any{"/"}},
		"bad pattern":    map[string]any{"hosts": host, "files": []any{"/login[.css"}},
		"question":       map[string]any{"hosts": host, "files": []any{"/login.css?v=1"}},
		"number":         map[string]any{"hosts": host, "files": []any{7}},
	} {
		if _, err := readPageCopies(map[string]any{"sign_in_page": bad}); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
}

func TestSignInPageCopied(t *testing.T) {
	f, all := startedWith(t, t.TempDir(), pageCopySettings([]any{"login.example.com"}, []any{"/login.css"}))
	visit := func(from, referer string, inHeaders bool) (got []*core.Alert) {
		before := len(*all)
		event := core.NewSecurityEvent("nginx", "http_request", core.SeverityInfo, "GET /login.css")
		event.SourceIP = from
		event.Details["method"], event.Details["path"], event.Details["status_code"] = "GET", "/login.css", 200
		if inHeaders {
			event.Details["headers"] = map[string]any{"Referer": referer}
		} else {
			event.Details["referer"] = referer
		}
		if err := f.HandleEvent(event); err != nil {
			t.Fatal(err)
		}
		for _, a := range (*all)[before:] {
			if a.Type == "sign_in_page_copied" {
				got = append(got, a)
			}
		}
		return got
	}
	first := visit("198.51.100.1", "https://evil.example/", false)
	if len(first) != 1 || first[0].Severity != core.SeverityMedium || !first[0].ObservationOnly || !strings.Contains(first[0].Description, "evil.example uses /login.css") || !strings.Contains(first[0].Description, "198.51.100.1") {
		t.Fatalf("%+v", first)
	}
	if got := append(visit("198.51.100.1", "https://evil.example/", false), visit("198.51.100.2", "https://evil.example/", true)...); len(got) != 0 {
		t.Errorf("%+v", got)
	}
	if got := visit("198.51.100.3", "https://evil.example/", true); len(got) != 1 || got[0].Severity != core.SeverityHigh {
		t.Errorf("%+v", got)
	}
	told := 0
	for i := range 60 {
		told += len(visit("198.51.100.1", fmt.Sprintf("https://made-up%d.example/", i), false))
	}
	if told != copyHostsADay-1 { // evil.example was the first
		t.Errorf("%d invented sites were told", told)
	}
	for i := range 3 {
		if got := visit(fmt.Sprintf("203.0.113.%d", i+1), "https://real.example/", false); (len(got) == 1) != (i == 2) {
			t.Errorf("visitor %d: %+v", i+1, got)
		}
	}
}
