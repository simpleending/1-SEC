package injection

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

func excepted(t *testing.T, entries ...map[string]any) (*Shield, *capPipeline, error) {
	t.Helper()
	list := []any{}
	for _, e := range entries {
		list = append(list, e)
	}
	cfg := core.DefaultConfig()
	cfg.Modules[ModuleName] = core.ModuleConfig{Enabled: true, Settings: map[string]any{"exceptions": list}}
	s, alerts := New(), newCapPipeline()
	err := s.Start(context.Background(), nil, alerts.pipeline, cfg)
	t.Cleanup(func() { _ = s.Stop() })
	return s, alerts, err
}

func exception(path, parameter string, rules ...any) map[string]any {
	return map[string]any{"path": path, "parameter": parameter, "rules": rules,
		"until": time.Now().AddDate(0, 1, 0).Format("2006-01-02"), "reason": "editor page, checked with the writers"}
}

func post(path, media, body string) *core.SecurityEvent {
	e := core.NewSecurityEvent("gateway", "http_request", core.SeverityInfo, "request")
	e.Source, e.SourceIP = "gateway", "93.184.20.9"
	e.Details = map[string]any{"method": "POST", "path": path, "body": body,
		"headers": map[string]any{"Content-Type": media}}
	return e
}

const (
	form   = "application/x-www-form-urlencoded"
	script = "%3Cscript%3Ealert(1)%3C/script%3E"
	drop   = "1;%20DROP%20TABLE%20users"
)

func TestExceptionCoversOneParameterOfOnePage(t *testing.T) {
	multipart := "--x\r\nContent-Disposition: form-data; name=\"content\"\r\n\r\n<script>alert(1)</script>\r\n--x\r\nContent-Disposition: form-data; name=\"title\"\r\n\r\nTITLE\r\n--x--\r\n"
	for what, tc := range map[string]struct {
		rule  map[string]any
		event *core.SecurityEvent
		loud  bool
	}{
		"form":                      {exception("/posts/new", "content", "xss"), post("/posts/new", form, "title=Hi&content="+script), false},
		"name of the rule":          {exception("/posts/new", "content", "xss_script_tag", "xss_dialog"), post("/posts/new", form, "content="+script), false},
		"folder":                    {exception("/posts/*", "content", "xss"), post("/posts/7/edit", form, "content="+script), false},
		"address":                   {exception("/search", "q", "xss"), post("/search?q="+script, form, ""), false},
		"json":                      {exception("/posts/new", "post.content", "xss"), post("/posts/new", "application/json", `{"post":{"tags":["a",{"b":1}],"content":["<script>alert(1)</script>"],"n":1}}`), false},
		"file form":                 {exception("/posts/new", "content", "xss"), post("/posts/new", "multipart/form-data; boundary=x", multipart), false},
		"another parameter":         {exception("/posts/new", "content", "xss"), post("/posts/new", form, "content=Hi&title="+script), true},
		"both parameters":           {exception("/posts/new", "content", "xss"), post("/posts/new", form, "content="+script+"&title="+script), true},
		"both in json":              {exception("/posts/new", "content", "xss"), post("/posts/new", "application/json", `{"content":"<script>alert(1)</script>","title":"<script>alert(1)</script>"}`), true},
		"same name deeper in json":  {exception("/posts/new", "content", "xss"), post("/posts/new", "application/json", `{"user":{"content":"<script>alert(1)</script>"}}`), true},
		"both in a file form":       {exception("/posts/new", "content", "xss"), post("/posts/new", "multipart/form-data; boundary=x", strings.Replace(multipart, "TITLE", "<script>alert(1)</script>", 1)), true},
		"another group":             {exception("/posts/new", "content", "xss"), post("/posts/new", form, "content="+drop), true},
		"another page":              {exception("/posts/new", "content", "xss"), post("/login", form, "content="+script), true},
		"begins like the folder":    {exception("/posts/*", "content", "xss"), post("/postsadmin", form, "content="+script), true},
		"folder left again":         {exception("/posts/*", "content", "xss"), post("/posts/../admin", form, "content="+script), true},
		"folder left, encoded":      {exception("/posts/*", "content", "xss"), post("/posts/%2e%2e/admin", form, "content="+script), true},
		"hidden slash":              {exception("/posts/*", "content", "xss"), post("/posts/a%2f..%2fadmin", form, "content="+script), true},
		"path parameter":            {exception("/posts/*", "content", "xss"), post("/posts/..;/admin", form, "content="+script), true},
		"critical by group":         {exception("/db", "sql", "sqli"), post("/db", form, "sql="+drop), true},
		"list written as a name":    {exception("/posts/new", "content", "xss"), post("/posts/new", form, "content[]="+script), true},
		"broken json":               {exception("/posts/new", "content", "xss"), post("/posts/new", "application/json", `{"content":"<script>alert(1)</script>"`), true},
		"two lines name the field":  {exception("/posts/new", "content", "xss"), post("/posts/new", "multipart/form-data; boundary=x", strings.Replace(multipart, "name=\"content\"", "name=\"content\"\r\nContent-Disposition: form-data; name=\"title\"", 1)), true},
		"script in the next header": {exception("/posts/new", "content", "xss"), post("/posts/new?a="+script, form, "content=Hi"), true},
	} {
		s, alerts, err := excepted(t, tc.rule)
		if err != nil {
			t.Fatalf("%s: %v", what, err)
		}
		if err := s.HandleEvent(tc.event); err != nil {
			t.Fatal(err)
		}
		if loud := alerts.count() > 0; loud != tc.loud {
			t.Errorf("%s: %d alerts", what, alerts.count())
		}
		hits := s.exceptions.Status()[0].Hits
		if !tc.loud && hits == 0 {
			t.Errorf("%s: what stayed quiet was not counted", what)
		}
	}
}

func TestExceptionForACriticalRuleNeedsItsName(t *testing.T) {
	plain, before, _ := excepted(t)
	_ = plain.HandleEvent(post("/db", form, "sql="+drop))
	if before.count() == 0 || before.alerts[0].Severity != core.SeverityCritical {
		t.Fatal("the example must be critical")
	}
	var names []any
	for _, d := range plain.AnalyzeInput("1; DROP TABLE users", "query") {
		names = append(names, d.PatternName)
	}
	s, alerts, err := excepted(t, exception("/db", "sql", names...))
	if err != nil {
		t.Fatal(err)
	}
	_ = s.HandleEvent(post("/db", form, "sql="+drop))
	if alerts.count() != 0 {
		t.Errorf("named rules %v: %s", names, alerts.alerts[0].Description)
	}
}

func TestExceptionForHeadersAndCookies(t *testing.T) {
	with := func(name, value string) *core.SecurityEvent {
		e := post("/a", form, "")
		e.Details["headers"] = map[string]any{name: value}
		return e
	}
	for parameter, e := range map[string]*core.SecurityEvent{
		"header Referer": with("Referer", "https://a.example/?q=<script>alert(1)</script>"),
		"cookie draft":   with("Cookie", "a=1; draft=<script>alert(1)</script>; b=2"),
	} {
		loud, all, _ := excepted(t)
		_ = loud.HandleEvent(e)
		if all.count() == 0 {
			t.Fatalf("%s: the example must be found without an exception", parameter)
		}
		s, alerts, err := excepted(t, exception("/a", parameter, "xss"))
		if err != nil {
			t.Fatal(err)
		}
		_ = s.HandleEvent(e)
		if alerts.count() != 0 {
			t.Errorf("%s: still loud", parameter)
		}
	}
}

func TestExceptionEndsByItself(t *testing.T) {
	old := exception("/posts/new", "content", "xss")
	old["until"] = "2026-01-01"
	s, alerts, err := excepted(t, old)
	if err != nil {
		t.Fatal(err)
	}
	_ = s.HandleEvent(post("/posts/new", form, "content="+script))
	if row := s.exceptions.Status()[0]; alerts.count() == 0 || row.State != "expired" || row.Until != "2026-01-01" {
		t.Errorf("%d alerts, %+v", alerts.count(), row)
	}
}

func TestWrongExceptionStopsTheStart(t *testing.T) {
	change := func(key string, value any) map[string]any {
		e := exception("/posts/new", "content", "xss")
		if value == nil {
			delete(e, key)
		} else {
			e[key] = value
		}
		return e
	}
	for what, e := range map[string]map[string]any{
		"everything":    change("path", "/*"),
		"star inside":   change("path", "/a/*/b"),
		"no slash":      change("path", "posts"),
		"no path":       change("path", nil),
		"leaves folder": change("path", "/a/../b"),
		"no parameter":  change("parameter", nil),
		"no rules":      change("rules", nil),
		"empty rules":   change("rules", []any{}),
		"unknown rule":  change("rules", []any{"xss", "sqlli"}),
		"no reason":     change("reason", nil),
		"no end":        change("until", nil),
		"bad end":       change("until", "next year"),
		"too late":      change("until", "2099-01-01"),
		"unknown field": change("expires", "2027-03-01"),
	} {
		if _, _, err := excepted(t, e); err == nil || !strings.Contains(err.Error(), "entry 1") {
			t.Errorf("%s: %v", what, err)
		}
	}
}
