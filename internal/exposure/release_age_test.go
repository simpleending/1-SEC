package exposure

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestYoungReleases(t *testing.T) {
	now := time.Date(2027, 1, 2, 12, 0, 0, 0, time.UTC)
	day := func(n int) string { return now.AddDate(0, 0, -n).Format(time.RFC3339) }
	var mu sync.Mutex
	asked := map[string]int{}
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path := r.URL.EscapedPath()
		mu.Lock()
		asked[r.Method+" "+path]++
		count := asked[r.Method+" "+path]
		mu.Unlock()
		changed := func(days int) {
			w.Header().Set("Last-Modified", now.AddDate(0, 0, -days).Format(http.TimeFormat))
		}
		switch path {
		case "/old/-/old-1.0.0.tgz":
			changed(900)
		case "/young/-/young-2.0.0.tgz":
			changed(1)
		case "/moved/-/moved-1.0.0.tgz": // an old release whose file was touched again
			changed(1)
		case "/@team/tool/-/tool-1.2.3.tgz":
			// no date at all
		case "/young":
			fmt.Fprintf(w, `{"name":"young","versions":{"2.0.0":{"time":{"2.0.0":"%s"},"a":[1,{"b":null}]}},"time":{"created":"%s","2.0.0":"%s","unpublished":{"x":1}}}`, day(700), day(800), day(1))
		case "/moved":
			fmt.Fprintf(w, `{"time":{"1.0.0":"%s"}}`, day(700))
		case "/@team%2ftool":
			fmt.Fprintf(w, `{"time":{"1.2.3":"%s"}}`, day(3))
		case "/untimed/-/untimed-1.0.0.tgz", "/broken/-/broken-1.0.0.tgz":
		case "/untimed":
			fmt.Fprint(w, `{"name":"untimed"}`)
		case "/broken":
			fmt.Fprint(w, `{"time":`)
		case "/pypi/late/1.0/json": // a second file came years after the release
			fmt.Fprintf(w, `{"urls":[{"upload_time_iso_8601":"%s"},{"upload_time_iso_8601":"%s"}]}`, day(900), day(2))
		case "/pypi/empty/1.0/json":
			fmt.Fprint(w, `{"urls":[]}`)
		case "/api/v2/rubygems/rack/versions/3.1.8.json":
			fmt.Fprintf(w, `{"name":"rack","created_at":"%s"}`, day(5))
		case "/api/v2/rubygems/away/versions/1.0.json":
			http.Redirect(w, r, "https://other.example/", http.StatusFound)
		case "/api/v2/rubygems/busy/versions/1.0.json":
			if count == 1 {
				w.WriteHeader(http.StatusTooManyRequests)
				return
			}
			fmt.Fprintf(w, `{"created_at":"%s"}`, day(50))
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	r := NewRegistries()
	r.npm, r.pypi, r.gems, r.now = server.URL, server.URL, server.URL, func() time.Time { return now }
	r.client.Transport = server.Client().Transport

	p := &Project{}
	add := func(scope, name, version, registry string) {
		p.Packages = append(p.Packages, Package{Component: Component{Scope: scope, Name: name, Version: version}, Files: []string{"lock"}, Registry: registry})
	}
	for _, c := range [][3]string{
		{"npm", "old", "1.0.0"}, {"npm", "young", "2.0.0"}, {"npm", "moved", "1.0.0"}, {"npm", "@team/tool", "1.2.3+build"}, {"npm", "untimed", "1.0.0"}, {"npm", "broken", "1.0.0"},
		{"npm", "gone", "1.0.0"}, {"npm", "../up", "1.0.0"}, {"npm", "old", "../../x"}, {"pypi", "late", "1.0"}, {"pypi", "empty", "1.0"},
		{"rubygems", "rack", "3.1.8"}, {"rubygems", "away", "1.0"}, {"rubygems", "busy", "1.0"}, {"go", "example.com/a", "v1.0.0"}, {"debian:12", "bash", "5.2"},
	} {
		add(c[0], c[1], c[2], "")
	}
	add("npm", "inside", "1.0.0", "npm.corp.example")

	var got []string
	for _, y := range p.YoungReleases(context.Background(), r, 7*24*time.Hour) {
		got = append(got, y.Name)
	}
	if text := strings.Join(got, " "); text != "young late @team/tool rack" {
		t.Errorf("young are %q", text)
	}
	var notes []string
	for _, u := range p.Unchecked {
		notes = append(notes, u.Reason)
	}
	text := strings.Join(notes, "\n")
	for _, want := range []string{"1 releases is not known, because the public registry does not have them", "npm gone 1.0.0", "unusual): npm ../up 1.0.0, npm old ../../x",
		"names no time): npm untimed 1.0.0, PyPI empty 1.0", "cannot be read): npm broken", "gave no answer): RubyGems away", "a registry of your own", "not for Go"} {
		if !strings.Contains(text, want) {
			t.Errorf("%q is missing in:\n%s", want, text)
		}
	}
	mu.Lock()
	defer mu.Unlock()
	for path := range asked {
		if strings.Contains(path, "inside") || strings.Contains(path, "..") || strings.Contains(path, "bash") || path == "GET /old" {
			t.Errorf("%s was asked", path)
		}
	}
}

func TestReleaseAgesStop(t *testing.T) {
	var mu sync.Mutex
	count := 0
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		mu.Lock()
		count++
		mu.Unlock()
		w.WriteHeader(http.StatusBadGateway)
	}))
	defer server.Close()
	r := NewRegistries()
	r.pypi, r.client.Transport, r.pause = server.URL, server.Client().Transport, time.Millisecond
	p := &Project{}
	for i := range 500 {
		p.Packages = append(p.Packages, Package{Component: Component{Scope: "pypi", Name: fmt.Sprint("p", i), Version: "1"}})
	}
	if got := p.YoungReleases(context.Background(), r, time.Hour); len(got) != 0 || len(p.Unchecked) != 2 || count > 2*(maxReleaseFails+releaseWorkers) {
		t.Error(got, p.Unchecked, count)
	}
	ctx, stop := context.WithCancel(context.Background())
	stop()
	p = &Project{Packages: p.Packages[:3]}
	if p.YoungReleases(ctx, r, time.Hour); len(p.Unchecked) != 1 || !strings.Contains(p.Unchecked[0].Reason, "the time was over") {
		t.Error(p.Unchecked)
	}
}
