package api

import (
	"context"
	"encoding/json"
	"fmt"
	"github.com/1sec-project/1sec/internal/exposure"
	x "github.com/1sec-project/1sec/internal/exposureexplain"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

type apiExplanationFixture struct {
	allowed bool
	calls   int
	facts   x.Facts
	after   func()
	reject  bool
}
type apiExplanationGuard struct {
	f     *apiExplanationFixture
	valid func() bool
}

func (g apiExplanationGuard) Provider() x.Provider { return g.f.Provider() }
func (g apiExplanationGuard) Choose(ctx context.Context, f x.Facts) (x.Focus, error) {
	if _, bounded := ctx.Deadline(); !bounded || !g.valid() {
		return "", x.ErrReady
	}
	g.f.calls++
	g.f.facts = f
	if g.f.after != nil {
		g.f.after()
	}
	if !g.valid() || g.f.reject {
		return "", x.ErrReady
	}
	return x.Verify, nil
}
func (f *apiExplanationFixture) Model() string            { return "fixture-model" }
func (f *apiExplanationFixture) Provider() x.Provider     { return x.Claude }
func (f *apiExplanationFixture) PublicFeed(n string) bool { return f.allowed && n == "vendor" }
func (f *apiExplanationFixture) Permits(tenant, id string) bool {
	return tenant == "sample-team" && id == "named"
}
func (f *apiExplanationFixture) Guard(check func() bool) x.Route {
	return apiExplanationGuard{f, check}
}

func TestExposureExplanationAuthorizedBoundary(t *testing.T) {
	s := operatorServer(t)
	named := operatorKey(t, s, "named", "analyst")
	viewer := operatorKey(t, s, "view", "viewer")
	other := operatorKey(t, s, "other", "analyst")
	now := time.Now().UTC().Truncate(time.Second)
	c := exposure.Config{Enabled: true, Tenant: "sample-team", Assets: []exposure.AssetConfig{{ID: "private-host", Kind: "host"}}, Feeds: []exposure.FeedConfig{{Name: "vendor", Authority: exposure.AuthorityVendor, Ecosystems: []string{"npm"}}}}
	m, err := exposure.Open(c, t.TempDir(), exposure.Options{Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { m.Close() })
	s.engine.Config.Exposure = c
	s.engine.Exposure = m
	f := &apiExplanationFixture{allowed: true}
	s.exposureRoute = f
	s.exposureEpoch = "fixture"
	item := exposure.Import{Tenant: "sample-team", Asset: "private-host", Format: exposure.FormatNPM, ObservedAt: now, Complete: true, Document: []byte(`{"lockfileVersion":3,"packages":{"node_modules/sample":{"version":"1.0.0"}}}`)}
	snap := fmt.Sprintf(`{"format":%q,"feed":"vendor","complete":true,"generated_at":%q,"advisories":[{"id":"TEST-PACKAGE-1","modified":%q,"published":%q,"summary":"Synthetic record","affected":[{"package":{"name":"sample","ecosystem":"npm"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"2.0.0"}]}]}]}]}`, exposure.SnapshotFormat, now.Format(time.RFC3339), now.Format(time.RFC3339), now.Format(time.RFC3339))
	if _, e := m.ImportAdvisories("vendor", []byte(snap)); e != nil {
		t.Fatal(e)
	}
	if _, e := m.ImportInventory(item); e != nil {
		t.Fatal(e)
	}
	page, e := m.Findings(exposure.Query{})
	if e != nil || len(page.Items) != 1 {
		t.Fatal(e, page.Total)
	}
	row := page.Items[0]
	serialize := func(id, rev string) string {
		b, _ := json.Marshal(map[string]string{"id": id, "revision": rev})
		return string(b)
	}
	body := serialize(row.ID, row.Revision)
	post := func(key, ifMatch, body string, want int) string {
		t.Helper()
		r := httptest.NewRequest("POST", exposurePath+"/explain", strings.NewReader(body))
		r.RemoteAddr = "127.0.0.1:3000"
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("If-Match", ifMatch)
		if key != "" {
			r.Header.Set("Authorization", "Bearer "+key)
		}
		w := httptest.NewRecorder()
		s.server.Handler.ServeHTTP(w, r)
		if w.Code != want {
			t.Fatalf("expected %d, got %d: %s", want, w.Code, w.Body.String())
		}
		return w.Body.String()
	}
	for _, key := range []string{named, other, "test-key"} {
		w := operatorRequest(s, "GET", exposurePath+"/explain", key, "")
		if w.Code != 200 || strings.Contains(w.Body.String(), "fixture-model") != (key == named) {
			t.Fatalf("availability: %d %s", w.Code, w.Body.String())
		}
	}
	const epoch = `"fixture"`
	post("", epoch, body, 401)
	post(viewer, epoch, body, 403)
	post(other, epoch, body, 403)
	post("test-key", epoch, body, 403)
	post(named, `"other"`, body, 412)
	post(named, epoch, `{"provider":"openai"}`, 400)
	post(named, epoch, serialize(row.ID, "old"), 409)
	f.allowed = false
	post(named, epoch, body, 400)
	f.allowed = true
	if f.calls != 0 {
		t.Fatal("unapproved requests reached provider")
	}
	got := post(named, epoch, body, 200)
	if !strings.Contains(got, `"assisted":true`) || !strings.Contains(got, "TEST-PACKAGE-1") || strings.Contains(got, "private-host") || f.calls != 1 || !f.facts.PublishedFix {
		t.Fatal(got, f.calls, f.facts)
	}
	f.reject = true
	got = post(named, epoch, body, 200)
	if !strings.Contains(got, `"assisted":false`) {
		t.Fatal(got)
	}
	f.reject = false
	before, _ := json.Marshal(row)
	again, _ := m.Findings(exposure.Query{})
	after, _ := json.Marshal(again.Items[0])
	if string(before) != string(after) {
		t.Fatal("explanation altered deterministic finding")
	}
	f.after = func() {
		now = now.Add(2 * time.Second)
		item.ObservedAt = now
		if _, e := m.ImportInventory(item); e != nil {
			t.Fatal(e)
		}
	}
	post(named, epoch, body, 409)
	current, _ := m.Findings(exposure.Query{})
	f.after = func() {
		if e := s.engine.Operators.Revoke("named"); e != nil {
			t.Fatal(e)
		}
	}
	got = post(named, epoch, serialize(current.Items[0].ID, current.Items[0].Revision), 403)
	if strings.Contains(got, `"assisted":true`) {
		t.Fatal("released answer to revoked operator")
	}
}
