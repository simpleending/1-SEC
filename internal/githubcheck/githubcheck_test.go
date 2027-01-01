package githubcheck

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/1sec-project/1sec/internal/filecheck"
)

const (
	repoPath = "/repos/octocat/Hello-World"
	token    = "github_pat_test_value"
)

// answers are bodies by path. A number in front of a body is the status.
type answers map[string]string

// samples are the examples of GitHub's own description of the API, at the
// addresses where the check asks for them.
func samples(t *testing.T) answers {
	t.Helper()
	data, err := os.ReadFile("testdata/samples.json")
	if err != nil {
		t.Fatal(err)
	}
	var all map[string]json.RawMessage
	if err := json.Unmarshal(data, &all); err != nil {
		t.Fatal(err)
	}
	out := answers{}
	for path, body := range all {
		path = strings.NewReplacer("{owner}", "octocat", "{repo}", "Hello-World", "{branch}", "master", "{org}", "octocat").Replace(path)
		out[path] = string(body)
	}
	return out
}

func (a answers) with(path, body string) answers {
	a[path] = body
	return a
}

// swap changes one part of an answer, which must be there.
func (a answers) swap(t *testing.T, path, old, now string) answers {
	t.Helper()
	if !strings.Contains(a[path], old) {
		t.Fatalf("%s has no %s", path, old)
	}
	a[path] = strings.ReplaceAll(a[path], old, now)
	return a
}

func run(t *testing.T, a answers, o Options) (*filecheck.Report, []string, error) {
	t.Helper()
	var mu sync.Mutex
	var asked []string
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		asked = append(asked, r.Method+" "+r.URL.RequestURI())
		mu.Unlock()
		if r.Header.Get("Authorization") != "Bearer "+token || r.Header.Get("X-GitHub-Api-Version") == "" {
			t.Error("the headers are not complete:", r.Header)
		}
		body, ok := a[r.URL.EscapedPath()+"?affiliation="+r.URL.Query().Get("affiliation")]
		if !ok {
			body, ok = a[r.URL.EscapedPath()]
		}
		if !ok {
			body = `404 {"message":"Not Found"}`
		}
		var status int
		if n, _ := fmt.Sscanf(body, "%3d ", &status); n == 1 && status > 199 && body[3] == ' ' {
			if status == http.StatusMovedPermanently {
				w.Header().Set("Location", "https://192.0.2.1/stolen")
			}
			w.WriteHeader(status)
			body = body[4:]
		}
		fmt.Fprint(w, body)
	}))
	defer s.Close()
	if o.Repository == "" {
		o.Repository = "octocat/Hello-World"
	}
	o.API, o.Token, o.HTTP = s.URL, token, s.Client()
	if o.Now.IsZero() {
		o.Now = time.Date(2014, 12, 20, 0, 0, 0, 0, time.UTC)
	}
	r, err := Run(context.Background(), o)
	return r, asked, err
}

// found lists the results that are no pass.
func found(r *filecheck.Report) []string {
	var out []string
	for _, f := range r.Findings {
		out = append(out, f.Check+" "+f.Status+" "+f.Severity)
	}
	slices.Sort(out)
	return out
}

func same(t *testing.T, name string, r *filecheck.Report, want ...string) {
	t.Helper()
	slices.Sort(want)
	if got := found(r); !slices.Equal(got, want) {
		t.Errorf("%s:\n got %q\nwant %q", name, got, want)
	}
}

// protected is a repository without a finding, built from the samples.
func protected(t *testing.T) answers {
	return samples(t).
		swap(t, repoPath, `"private": false`, `"private": false, "security_and_analysis": {"secret_scanning": {"status": "enabled"}, "secret_scanning_push_protection": {"status": "enabled"}}`).
		swap(t, repoPath, `"type": "User"`, `"type": "Organization"`).
		swap(t, repoPath+"/branches/master", `"protected": false`, `"protected": true`).
		swap(t, repoPath+"/branches/master/protection", "\"allow_force_pushes\": {\n   \"enabled\": true", "\"allow_force_pushes\": {\n   \"enabled\": false").
		swap(t, repoPath+"/branches/master/protection", "\"lock_branch\": {\n   \"enabled\": true", "\"lock_branch\": {\n   \"enabled\": false").
		swap(t, repoPath+"/actions/permissions/workflow", `"can_approve_pull_request_reviews": true`, `"can_approve_pull_request_reviews": false`).
		swap(t, repoPath+"/hooks", `"insecure_ssl": "0"`, `"insecure_ssl": "0", "secret": "********"`)
}

func TestSamplesOfGitHub(t *testing.T) {
	// The documented answers as they are: the example branch is not protected,
	// and workflows may approve. The example hook has no secret.
	r, asked, err := run(t, samples(t), Options{})
	if err != nil {
		t.Fatal(err)
	}
	same(t, "samples", r, "github-branch-unprotected fail medium", "github-workflow-approve fail medium", "github-webhook-secret fail low",
		"github-secret-scanning unknown medium", "github-push-protection unknown medium")
	want := []string{
		"GET " + repoPath,
		"GET " + repoPath + "/branches/master",
		"GET " + repoPath + "/rules/branches/master?page=1&per_page=100",
		"GET " + repoPath + "/actions/permissions/workflow",
		"GET " + repoPath + "/keys?page=1&per_page=100",
		"GET " + repoPath + "/hooks?page=1&per_page=100",
	}
	if !slices.Equal(asked, want) {
		t.Errorf("asked %q", asked)
	}

	r, asked, err = run(t, protected(t), Options{})
	if err != nil {
		t.Fatal(err)
	}
	same(t, "protected", r)
	if r.Summary.Pass != len(rules) || len(asked) != 9 {
		t.Error(r.Summary, asked)
	}
	for _, want := range []string{"GET /orgs/octocat", "GET " + repoPath + "/collaborators?affiliation=outside&page=1&per_page=100", "GET " + repoPath + "/branches/master/protection"} {
		if !slices.Contains(asked, want) {
			t.Error("not asked:", want)
		}
	}
}

func TestEachWrongSetting(t *testing.T) {
	const (
		branch   = repoPath + "/branches/master"
		classic  = branch + "/protection"
		byRule   = repoPath + "/rules/branches/master"
		none     = `404 {"message":"Branch not protected"}`
		workflow = repoPath + "/actions/permissions/workflow"
	)
	for name, c := range map[string]struct {
		change func(a answers)
		want   []string
	}{
		"no approval needed": {func(a answers) {
			a.swap(t, classic, `"required_approving_review_count": 2`, `"required_approving_review_count": 0`)
		}, []string{"github-no-review fail medium"}},
		"no pull request needed": {func(a answers) { a.swap(t, classic, `"required_pull_request_reviews"`, `"other"`) }, []string{"github-no-review fail medium"}},
		"force push in classic rule": {func(a answers) {
			a[classic] = `{"allow_force_pushes":{"enabled":true},"required_pull_request_reviews":{"required_approving_review_count":1}}`
		}, []string{"github-force-push fail medium"}},
		"ruleset without a review": {func(a answers) {
			a[classic] = none
			a[byRule] = `[{"type":"pull_request","parameters":{"required_approving_review_count":0}},{"type":"non_fast_forward"}]`
		}, []string{"github-no-review fail medium"}},
		"ruleset with force push": {func(a answers) {
			a[classic] = none
			a[byRule] = `[{"type":"pull_request","parameters":{"required_approving_review_count":1}}]`
		}, []string{"github-force-push fail medium"}},
		"ruleset does it all": {func(a answers) {
			a[classic] = none
			a[byRule] = `[{"type":"pull_request","parameters":{"required_approving_review_count":1}},{"type":"non_fast_forward"}]`
		}, nil},
		"ruleset adds to classic": {func(a answers) {
			a[classic] = `{"allow_force_pushes":{"enabled":true}}`
			a[byRule] = `[{"type":"pull_request","parameters":{"required_approving_review_count":1}},{"type":"non_fast_forward"}]`
		}, nil},
		"locked":              {func(a answers) { a[classic] = `{"allow_force_pushes":{"enabled":true},"lock_branch":{"enabled":true}}` }, nil},
		"only a name pattern": {func(a answers) { a.swap(t, branch, `"protected": true`, `"protected": false`) }, []string{"github-branch-unprotected fail medium"}},
		"write by default":    {func(a answers) { a.swap(t, workflow, `"read"`, `"write"`) }, []string{"github-workflow-write fail medium"}},
		"writable key":        {func(a answers) { a.swap(t, repoPath+"/keys", `"read_only": true`, `"read_only": false`) }, []string{"github-deploy-key-write fail medium"}},
		"disabled key": {func(a answers) {
			a.swap(t, repoPath+"/keys", `"read_only": true`, `"read_only": false`).swap(t, repoPath+"/keys", `"enabled": true`, `"enabled": false`)
		}, nil},
		"old key":               {func(a answers) { a.swap(t, repoPath+"/keys", `"2014-12-10`, `"2013-12-10`) }, []string{"github-deploy-key-old fail low"}},
		"http hook":             {func(a answers) { a.swap(t, repoPath+"/hooks", "https://example.com", "http://example.com") }, []string{"github-webhook-tls fail medium"}},
		"unchecked certificate": {func(a answers) { a.swap(t, repoPath+"/hooks", `"insecure_ssl": "0"`, `"insecure_ssl": "1"`) }, []string{"github-webhook-tls fail medium"}},
		"the same as a number":  {func(a answers) { a.swap(t, repoPath+"/hooks", `"insecure_ssl": "0"`, `"insecure_ssl": 1`) }, []string{"github-webhook-tls fail medium"}},
		"hook that is off": {func(a answers) {
			a.swap(t, repoPath+"/hooks", "https://example.com", "http://example.com").swap(t, repoPath+"/hooks", `"active": true`, `"active": false`)
		}, nil},
		"no push protection": {func(a answers) {
			a.swap(t, repoPath, `"secret_scanning_push_protection": {"status": "enabled"}`, `"secret_scanning_push_protection": {"status": "disabled"}`)
		}, []string{"github-push-protection fail medium"}},
		"no secret scanning": {func(a answers) { a.swap(t, repoPath, `"status": "enabled"`, `"status": "disabled"`) }, []string{"github-secret-scanning fail medium"}},
		"no second factor": {func(a answers) {
			a.swap(t, "/orgs/octocat", `"two_factor_requirement_enabled": true`, `"two_factor_requirement_enabled": false`)
		}, []string{"github-org-second-factor fail medium"}},
		"second factor not shown": {func(a answers) {
			a.swap(t, "/orgs/octocat", `"two_factor_requirement_enabled": true`, `"two_factor_requirement_enabled": null`)
		}, []string{"github-org-second-factor unknown medium"}},
		"administrator from outside": {func(a answers) { a.swap(t, repoPath+"/collaborators", `"admin": false`, `"admin": true`) }, []string{"github-outside-admin fail medium"}},
	} {
		a := protected(t)
		c.change(a)
		r, _, err := run(t, a, Options{})
		if err != nil {
			t.Error(name, err)
			continue
		}
		same(t, name, r, c.want...)
	}
}

// What the token may not see is unknown, and never a pass.
func TestHiddenSettingsAreUnknown(t *testing.T) {
	all := protected(t)
	for path, want := range map[string][]string{
		"/branches/master":              {"github-branch-unprotected"},
		"/branches/master/protection":   {"github-no-review", "github-force-push"},
		"/rules/branches/master":        nil, // the classic rule is enough
		"/actions/permissions/workflow": {"github-workflow-write", "github-workflow-approve"},
		"/keys":                         {"github-deploy-key-write", "github-deploy-key-old"},
		"/hooks":                        {"github-webhook-tls", "github-webhook-secret"},
		"/collaborators":                {"github-outside-admin"},
	} {
		for _, body := range []string{`403 {"message":"Resource not accessible by integration"}`, `404 {"message":"Not Found"}`, `502 oops`, `<html>`, `{"a":1}`, `429 {}`} {
			a := answers{}
			for k, v := range all {
				a[k] = v
			}
			if path == "/branches/master/protection" && body == `{"a":1}` {
				continue // an answer without these parts means that they are off
			}
			r, _, err := run(t, a.with(repoPath+path, body), Options{})
			if err != nil {
				t.Error(path, err)
				continue
			}
			var full []string
			for _, id := range want {
				full = append(full, id+" unknown "+rules[id].Severity)
			}
			same(t, path+" "+body, r, full...)
		}
	}
	// Nothing but the public parts: the branch is known, the rest is not.
	a := samples(t)
	for _, path := range []string{"/actions/permissions/workflow", "/keys", "/hooks"} {
		a[repoPath+path] = `403 {"message":"Resource not accessible by integration"}`
	}
	r, _, err := run(t, a, Options{})
	if err != nil || r.Summary.Unknown != 8 || r.Summary.Fail != 1 || r.Summary.Pass != 0 {
		t.Error(err, found(r))
	}
}

func TestPrivateProjects(t *testing.T) {
	private := func() answers {
		return samples(t).swap(t, repoPath, `"private": false`, `"private": true, "security_and_analysis": {"secret_scanning": {"status": "disabled"}}`).
			with(repoPath+"/branches/master/protection", `403 {"message":"Upgrade to GitHub Pro or make this repository public to enable this feature."}`).
			with(repoPath+"/rules/branches/master", `403 {"message":"Upgrade to GitHub Pro or make this repository public to enable this feature."}`)
	}
	// One person: all low.
	r, _, err := run(t, private(), Options{})
	if err != nil {
		t.Fatal(err)
	}
	same(t, "one person", r, "github-branch-unprotected fail low", "github-workflow-approve fail low", "github-webhook-secret fail low", "github-secret-scanning fail low")
	// Two persons, or nobody knows: not low.
	for _, body := range []string{`[{"login":"a"},{"login":"b"}]`, `403 {}`} {
		if r, _, err = run(t, private().with(repoPath+"/collaborators", body), Options{}); err != nil {
			t.Fatal(err)
		}
		same(t, body, r, "github-branch-unprotected fail medium", "github-workflow-approve fail medium", "github-webhook-secret fail low", "github-secret-scanning fail low")
	}
}

func TestRefusedRuns(t *testing.T) {
	for _, name := range []string{"", "octocat", "octocat/", "/x", "octocat/..", "octocat/a/b", "octocat/a?b", "../x", "octocat/a%2fb", "https://github.com/octocat/x"} {
		if _, err := Run(context.Background(), Options{Repository: name}); err == nil || !strings.Contains(err.Error(), "owner/name") {
			t.Errorf("%q: %v", name, err)
		}
	}
	for _, api := range []string{"http://github.example.com", "github.example.com", "https://", "https://user:secret@github.example.com", "https://github.example.com/?a=b"} {
		if _, err := Run(context.Background(), Options{Repository: "a/b", API: api}); err == nil || strings.Contains(err.Error(), "secret") {
			t.Errorf("%q: %v", api, err)
		}
	}
	if _, err := Run(context.Background(), Options{Repository: "a/b", Token: "two words"}); err == nil || strings.Contains(err.Error(), "words") {
		t.Error(err)
	}
	for body, want := range map[string]string{
		`401 {"message":"Bad credentials"}`: "does not accept this token", `404 {"message":"Not Found"}`: "does not exist",
		`301 {"message":"Moved Permanently"}`: "use the new name", `{}`: "not about a repository", `[]`: "another form",
	} {
		_, asked, err := run(t, answers{repoPath: body}, Options{})
		if err == nil || !strings.Contains(err.Error(), want) || strings.Contains(err.Error(), token) || len(asked) != 1 {
			t.Error(body, err, asked)
		}
	}
}

func TestManyPages(t *testing.T) {
	page := "[" + strings.TrimSuffix(strings.Repeat(`{"id":1,"title":"k","created_at":"2014-12-10T15:53:42Z","read_only":false},`, pageSize), ",") + "]"
	r, asked, err := run(t, protected(t).with(repoPath+"/keys", page), Options{})
	if err != nil {
		t.Fatal(err)
	}
	same(t, "endless list", r, "github-deploy-key-write unknown medium", "github-deploy-key-old unknown low")
	if n := len(asked); n != 8+maxPages {
		t.Error(n, "calls")
	}
}

// Names come from other people: a branch or a key must not break the address or
// the output.
func TestOddNames(t *testing.T) {
	a := protected(t).swap(t, repoPath, `"default_branch": "master"`, `"default_branch": "a/b?c#d"`).
		with(repoPath+"/branches/a%2Fb%3Fc%23d", `{"protected":false}`).
		with(repoPath+"/rules/branches/a%2Fb%3Fc%23d", `[]`).
		swap(t, repoPath+"/keys", "octocat@octomac", `\u001b[31mred\n::error::x`).swap(t, repoPath+"/keys", `"read_only": true`, `"read_only": false`).
		swap(t, repoPath+"/hooks", "https://example.com/webhook", "http://hooks.example.com/services/T0/B0/secretpart")
	r, _, err := run(t, a, Options{})
	if err != nil {
		t.Fatal(err)
	}
	same(t, "odd names", r, "github-branch-unprotected fail medium", "github-deploy-key-write fail medium", "github-webhook-tls fail medium")
	data, _ := json.Marshal(r)
	for _, bad := range []string{"secretpart", `\u001b[`, token} {
		if strings.Contains(string(data), bad) {
			t.Errorf("%q is in the result", bad)
		}
	}
}
