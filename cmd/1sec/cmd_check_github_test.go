package main

import (
	"bytes"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/1sec-project/1sec/internal/filecheck"
	"github.com/1sec-project/1sec/internal/githubcheck"
)

func TestCheckGitHubRefusesWrongOptions(t *testing.T) {
	t.Setenv("GITHUB_TOKEN", "")
	for _, args := range [][]string{
		{"--github", "no-owner"}, {"--github", ""}, {"--github-api", "https://github.example.com"}, {"--github", "a/b", "--files", "."}, {"--github", "a/b", "--cluster"},
		{"--github", "a/b", "--ai-tools"}, {"--github", "a/b", "--format", "xml"}, {"--github", "a/b", "--github-api", "http://127.0.0.1:1"}, {"--github", "a/b", "--fail-on", "none"},
		{"--github", "a/b", "--github-api", "https://127.0.0.1:1"}, // nobody is there
	} {
		if out, problems, code := agentCommand(t, "", append([]string{"check"}, args...)...); code != 2 || out != "" || !strings.Contains(problems, "error") {
			t.Errorf("%q: %d %q %q", args, code, out, problems)
		}
	}
	t.Setenv("GITHUB_TOKEN", "se cret")
	if _, problems, code := agentCommand(t, "", "check", "--github", "a/b"); code != 2 || strings.Contains(problems, "cret") {
		t.Error(code, problems)
	}
}

func TestGitHubReportForms(t *testing.T) {
	r := filecheck.NewGitHubReport("octocat/hello")
	rule := githubcheck.Rules()[0]
	r.Read["repository"] = 1
	r.Add(rule, filecheck.Fail, "branch main", "no protection")
	r.Add(githubcheck.Rules()[1], filecheck.Unknown, "deploy keys", "this token may not read it (403)")
	r.Add(githubcheck.Rules()[2], filecheck.Pass, "", "")
	r.Sort()
	if code := fileCheckExit(r, filecheck.Medium, false); code != 1 {
		t.Error("a finding gives 1, not", code)
	}
	if fileCheckExit(r, filecheck.High, false) != 0 || fileCheckExit(r, filecheck.High, true) != 2 {
		t.Error("unknown ends with 2 only with --strict")
	}
	var b bytes.Buffer
	writeFileCheck(&b, "Settings", r)
	wants(t, b.String(), "branch main", "UNKNOWN", "1 pass, 1 fail, 1 unknown", "Read: repository 1.", rule.Fix)
	b.Reset()
	writeFileSARIF(&b, r)
	wants(t, b.String(), rule.ID, `"kind": "open"`)
	if strings.Contains(b.String(), "k8s-") {
		t.Error("rules of other checks are listed")
	}

	saved := t.TempDir() + "/old.json"
	data, _ := json.Marshal(r)
	_ = os.WriteFile(saved, data, 0o600)
	again := filecheck.NewGitHubReport("octocat/hello")
	again.Add(rule, filecheck.Fail, "branch main", "no protection")
	again.Add(rule, filecheck.Fail, "branch dev", "no protection")
	if err := again.KeepNew(bytes.NewReader(data)); err != nil || again.Summary.Fail != 1 || again.Findings[0].Resource != "branch dev" {
		t.Error(err, again.Findings)
	}
	if err := filecheck.NewGitHubReport("octocat/other").KeepNew(bytes.NewReader(data)); err == nil {
		t.Error("results of two repositories were compared")
	}
}
