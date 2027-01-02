package exposure

import (
	"path/filepath"
	"strings"
	"testing"
)

func TestGovulncheck(t *testing.T) {
	dir := t.TempDir()
	report := func() *Report {
		r := &Report{Project: &Project{}}
		for _, f := range [][3]string{{"GO-1", "example.com/a", "v1.0.0"}, {"GHSA-2", "example.com/a", "v1.0.0"}, {"GO-3", "stdlib", "1.22.0"}, {"GO-4", "example.com/b", "v1.0.0"}, {"GO-5", "example.com/b", "v1.0.0"}} {
			r.Findings = append(r.Findings, ProjectFinding{ID: f[0], Name: f[1], Version: f[2], Scope: "go"})
		}
		r.Findings[1].Aliases = []string{"GO-2"}
		r.Findings = append(r.Findings, ProjectFinding{ID: "GHSA-x", Name: "one", Version: "1.0.0", Scope: "npm"})
		return r
	}
	file := strings.ReplaceAll(filepath.Join(dir, "cmd", "main.go"), `\`, `\\`)
	frames := `{"config":{"scan_level":"symbol","scan_mode":"source"}}
{"progress":{"message":"x"}}{"osv":{"id":"GO-1"}}
{"finding":{"osv":"GO-1","trace":[{"module":"example.com/a","version":"v1.0.0"}]}}
{"finding":{"osv":"GO-1","trace":[{"module":"example.com/a","version":"v1.0.0","package":"example.com/a/html","function":"Parse","receiver":"*Node"},{"module":"example.com/b","package":"b","function":"F"},{"module":"me","package":"me","function":"main","position":{"filename":"` + file + `","line":12}}]}}
{"finding":{"osv":"GO-2","trace":[{"module":"example.com/a","version":"v1.0.0","package":"example.com/a/html"}]}}
{"finding":{"osv":"GO-3","trace":[{"module":"stdlib","version":"v1.22.0","package":"net/http","function":"Get"},{"module":"me","position":{"filename":"../other/x.go","line":3}}]}}
{"finding":{"osv":"GO-4","trace":[{"module":"example.com/b","version":"v0.9.0","package":"example.com/b","function":"F"}]}}`
	r := report()
	if err := r.AddGovulncheck(dir, []byte(frames)); err != nil {
		t.Fatal(err)
	}
	for i, want := range []string{"called cmd/main.go:12 html.Node.Parse", "no_call_seen  ", "called ../other/x.go:3 http.Get", "", "", ""} {
		got := ""
		if u := r.Findings[i].Use; u != nil {
			got = u.State + " " + strings.Join(u.Places, ",") + " " + strings.Join(u.Functions, ",")
		}
		if got != want {
			t.Errorf("%s: %q, want %q", r.Findings[i].ID, got, want)
		}
	}
	if notes := strings.Join(r.UsageNotes, "\n"); !strings.Contains(notes, "nothing about 1 Go") || !strings.Contains(notes, "another version in 1 Go") {
		t.Error(notes)
	}
	for _, mode := range []string{strings.Replace(frames, `"source"`, `"binary"`, 1), strings.Replace(frames, `"symbol"`, `"module"`, 1)} {
		r = report()
		if err := r.AddGovulncheck(dir, []byte(mode)); err != nil || r.Findings[1].Use != nil || len(r.UsageNotes) != 3 {
			t.Error("a weaker run must not say that there is no call:", err, r.Findings[1].Use, r.UsageNotes)
		}
	}
	for _, bad := range []string{"", "{}", "no JSON", frames[:len(frames)-20], `[1]`} {
		if err := report().AddGovulncheck(dir, []byte(bad)); err == nil {
			t.Errorf("%.40q was taken", bad)
		}
	}
}

func TestPipReport(t *testing.T) {
	p, pins, err := ReadPipReport([]byte(`{"version":"1","install":[
		{"metadata":{"name":"A.b","version":"1.0"},"requested":true,"download_info":{"url":"https://files.pythonhosted.org/x/a.whl"}},
		{"metadata":{"name":"inner","version":"2.0"},"download_info":{"url":"https://user:word@pip.corp.example/x/a.whl"}},
		{"metadata":{"name":"disk","version":"3.0"},"download_info":{"url":"file:///wheels/a.whl"}},
		{"metadata":{"name":"git","version":"1"},"is_direct":true,"download_info":{"url":"https://example.test/x.git","vcs_info":{}}},
		{"metadata":{"name":"own","version":"1"},"is_direct":true,"download_info":{"url":"file:///src","dir_info":{}}},
		{"metadata":{"name":"odd","version":"1\n--index-url x"},"download_info":{"url":"https://files.pythonhosted.org/x"}}]}`))
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, pkg := range p.Packages {
		got = append(got, pkg.Name+" "+pkg.Version+" "+pkg.Registry)
	}
	if text := strings.Join(got, "; "); text != "a-b 1.0 ; disk 3.0 a folder; inner 2.0 pip.corp.example; odd  " {
		t.Error(text)
	}
	if text := strings.Join(pins, " "); text != "a-b==1.0 inner==2.0 disk==3.0" {
		t.Error(text)
	}
	if len(p.Unchecked) != 1 || len(p.Direct) != 1 || p.Direct[0].Name != "a-b" {
		t.Errorf("%+v %+v", p.Unchecked, p.Direct)
	}
	for _, bad := range []string{"", "{}", "[]", `{"version":"1"} x`} {
		if _, _, err := ReadPipReport([]byte(bad)); err == nil {
			t.Errorf("%q was taken", bad)
		}
	}
}
