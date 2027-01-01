package supplychain

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/1sec-project/1sec/internal/core"
)

const commit = "d23441a48e516b6c34aea4fa41551a30e30af803"

func issueList(t *testing.T, text string, trusted ...string) []string {
	t.Helper()
	issues, err := ReviewWorkflow(text, trusted)
	if err != nil {
		t.Fatalf("%v\n%s", err, text)
	}
	var out []string
	for _, i := range issues {
		out = append(out, fmt.Sprintf("%s %s %d", i.Severity, i.Kind, i.Line))
	}
	return out
}

func TestReviewWorkflowFindsWeakPlaces(t *testing.T) {
	const head = "on: push\npermissions: {contents: read}\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n"
	for _, c := range []struct {
		name, text string
		want       []string
	}{
		{"branch", head + "      - uses: someone/deploy@main\n", []string{"MEDIUM action_by_branch 7"}},
		{"branch with a path", head + "      - uses: someone/deploy/sub/dir@release/v1\n", []string{"MEDIUM action_by_branch 7"}},
		{"short commit is a moving name", head + "      - uses: someone/deploy@d23441a\n", []string{"MEDIUM action_by_branch 7"}},
		{"tag", head + "      - uses: someone/deploy@v3.1\n", []string{"LOW action_by_tag 7"}},
		{"a name that starts like GitHub's", head + "      - uses: actions-x/checkout@main\n", []string{"MEDIUM action_by_branch 7"}},
		{"GitHub's own action by branch", head + "      - uses: actions/checkout@main\n", []string{"LOW action_by_branch 7"}},
		{"image tag", head + "      - uses: docker://alpine:3.20\n", []string{"LOW image_by_tag 7"}},
		{"write-all", "on: push\npermissions: write-all\njobs:\n  a: {runs-on: x, steps: []}\n", []string{"MEDIUM rights_write_all 2"}},
		{"write-all in one job", "on: push\npermissions: {}\njobs:\n  a:\n    permissions: write-all\n    steps: []\n", []string{"MEDIUM rights_write_all 5"}},
		{"no rights set", "on: push\njobs:\n  a:\n    steps: []\n", []string{"LOW rights_not_set 3"}},
		{"secrets to another owner", "on: push\npermissions: {}\njobs:\n  a:\n    uses: someone/flows/.github/workflows/x.yml@" + commit + "\n    secrets: inherit\n", []string{"MEDIUM secrets_inherit 6"}},
		{"own computer", "on: [push, pull_request]\npermissions: {}\njobs:\n  a:\n    runs-on: [self-hosted, linux]\n    steps: []\n", []string{"MEDIUM own_runner_outside_code 5"}},
		{"own computer, condition with a way in", "on: pull_request\npermissions: {}\njobs:\n  a:\n    if: github.event.pull_request.head.repo.fork == false || github.actor == 'bot'\n    runs-on: self-hosted\n    steps: []\n", []string{"MEDIUM own_runner_outside_code 6"}},
		{"alias hides nothing", "on: push\npermissions: {}\nx: &u {uses: someone/deploy@main}\njobs:\n  a:\n    steps: [*u]\n", []string{"MEDIUM action_by_branch 3"}},
		{"action made of steps", "name: x\nruns:\n  using: composite\n  steps:\n    - uses: someone/deploy@master\n", []string{"MEDIUM action_by_branch 5"}},
	} {
		if got := issueList(t, c.text); !slices.Equal(got, c.want) {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
}

func TestReviewWorkflowLeavesOrdinaryFilesAlone(t *testing.T) {
	const head = "on: push\npermissions:\n  contents: read\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n"
	for _, text := range []string{
		head + "      - uses: actions/checkout@v6\n",
		head + "      - uses: actions/checkout@" + commit + " # v6\n",
		head + "      - uses: github/codeql-action/init@v4\n",
		head + "      - uses: someone/deploy@" + commit + "\n",
		head + "      - uses: ./.github/actions/build\n",
		head + "      - uses: docker://alpine@sha256:" + strings.Repeat("a", 64) + "\n",
		head + "      - run: echo uses someone/deploy@main and write-all\n",
		head + "      - name: 'uses: someone/deploy@main'\n        run: make\n",
		"on: push\njobs:\n  a:\n    permissions: {contents: write}\n    steps: []\n",
		"on: push\npermissions: read-all\njobs:\n  a:\n    uses: ./.github/workflows/x.yml\n    secrets: inherit\n",
		"on: push\npermissions: {}\njobs:\n  a:\n    runs-on: [self-hosted, linux]\n    steps: []\n",
		"on: [push, pull_request]\npermissions: {}\njobs:\n  a:\n    if: github.event_name != 'pull_request' || github.event.pull_request.head.repo.full_name == github.repository\n    runs-on: self-hosted\n    steps: []\n",
		"on: pull_request\npermissions: {}\njobs:\n  a:\n    runs-on: windows-latest\n    steps: []\n",
		"name: x\nruns:\n  using: node24\n  main: index.js\n",
	} {
		if got := issueList(t, text); got != nil {
			t.Errorf("%q in\n%s", got, text)
		}
	}
	if got := issueList(t, head+"      - uses: My-Company/deploy@main\n", "my-company"); got != nil {
		t.Errorf("trusted owner: %q", got)
	}
}

func TestReviewWorkflowSaysWhatItCannotRead(t *testing.T) {
	many := "on: push\njobs:\n  a: &j {steps: [" + strings.Repeat("{uses: a/b@v1},", 400) + "]}\n"
	for i := range 400 {
		many += fmt.Sprintf("  j%d: *j\n", i)
	}
	for name, text := range map[string]string{
		"broken": "jobs: [", "a list": "- a\n- b\n", "another build system": "stages: [build]\nbuild:\n  script: make\n", "empty": "",
		"huge": "jobs: {}\n#" + strings.Repeat("x", maxWorkflowBytes), "aliases without end": many,
	} {
		if issues, err := ReviewWorkflow(text, nil); err == nil {
			t.Errorf("%s was read: %v", name, issues)
		}
	}
}

// Our own build files must pass our own check.
func TestOwnWorkflowsPass(t *testing.T) {
	files, _ := filepath.Glob("../../../.github/workflows/*.yml")
	if len(files) < 5 {
		t.Fatalf("found only %d files", len(files))
	}
	for _, file := range files {
		data, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		if got := issueList(t, string(data)); got != nil {
			t.Errorf("%s: %q", file, got)
		}
	}
}

func TestWorkflowRightsAlertOnce(t *testing.T) {
	cp := newCapPipeline()
	s := startedSentinel(t, cp.pipeline)
	send := func(config string) {
		event := core.NewSecurityEvent("t", "pipeline_config_change", core.SeverityInfo, "x")
		event.Details["pipeline_name"], event.Details["pipeline_config"] = "release", config
		if err := s.HandleEvent(event); err != nil {
			t.Fatal(err)
		}
	}
	weak := "on: push\npermissions: write-all\njobs:\n  a:\n    steps:\n      - uses: someone/a@main\n      - uses: someone/b@main\n"
	before := cp.count()
	send(weak)
	send(weak)
	if got := cp.count() - before; got != 1 || !cp.hasAlertType("workflow_weak_settings") {
		t.Fatalf("%d alerts, want one for the file", got)
	}
	send(strings.ReplaceAll(weak, "someone/b@main", "someone/c@main"))
	if got := cp.count() - before; got != 2 {
		t.Fatalf("%d alerts after a change, want 2", got)
	}
}

func TestTrustedActionOwnersSetting(t *testing.T) {
	start := func(value any) error {
		cfg := core.DefaultConfig()
		cfg.Modules[ModuleName] = core.ModuleConfig{Enabled: true, Settings: map[string]any{"trusted_action_owners": value}}
		return New().Start(t.Context(), nil, nil, cfg)
	}
	if err := start([]any{"my-company"}); err != nil {
		t.Error(err)
	}
	for _, bad := range []any{"my-company", []any{}, []any{"my company"}, []any{"a/b"}, []any{"*"}, []any{3}} {
		if start(bad) == nil {
			t.Errorf("%v was accepted", bad)
		}
	}
}
