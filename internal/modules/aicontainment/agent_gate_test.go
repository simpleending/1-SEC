package aicontainment

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

const gatePolicy = `
agents: {dev: coder, bot: mailer}
roles:
  coder:
    tools:
      Bash:
        arguments:
          command: {pattern: '(go|git) [\w ./-]+', max_length: 60}
          description: {}
          timeout: {equals: ["1000", "2000"]}
      Write: {paths: [/work/repo]}
      apply_patch: {paths: [/work/repo]}
      Fetch:
        arguments:
          url: {hosts: [docs.example.com]}
      Tags:
        arguments:
          tags: {pattern: '[a-z]+'}
  mailer:
    no_sending_after_outside_text: true
    tools:
      read_page: {reads_outside: true}
      note:
      send_mail: {sends_out: true, per_hour: 3}
`

// startGate runs the module on a role policy and a data folder of its own.
func startGate(t *testing.T, policy, folder string) (*Containment, *capturingPipeline) {
	t.Helper()
	cfg := core.DefaultConfig()
	cfg.Bus.DataDir = folder
	settings := map[string]any{}
	if policy != "" {
		path := filepath.Join(t.TempDir(), "roles.yaml")
		if err := os.WriteFile(path, []byte(policy), 0o600); err != nil {
			t.Fatal(err)
		}
		settings["role_policy_file"] = path
	}
	cfg.Modules[ModuleName] = core.ModuleConfig{Enabled: true, Settings: settings}
	c, cp := New(), makeCapturingPipeline()
	if err := c.Start(context.Background(), nil, cp.pipeline, cfg); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Stop() })
	return c, cp
}

func decide(t *testing.T, c *Containment, call AgentCall) AgentVerdict {
	t.Helper()
	if call.Via == "" {
		call.Via = "hook"
	}
	verdict, event, err := c.DecideAgentCall(call)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.HandleEvent(event); err != nil {
		t.Fatal(err)
	}
	return verdict
}

func args(text string) map[string]any {
	var m map[string]any
	if err := json.Unmarshal([]byte(text), &m); err != nil {
		panic(err)
	}
	return m
}

func TestArgumentRules(t *testing.T) {
	for _, tc := range []struct{ tool, arguments, want string }{
		{"Bash", `{"command":"go test ./internal/core"}`, ""},
		{"Bash", `{"command":"git status","description":"look at the tree; then stop","timeout":2000}`, ""},
		{"Bash", `{"command":"git log --oneline"}`, ""},
		{"Write", `{"file_path":"/work/repo/a.go","content":"x"}`, ""},
		{"Write", `{"file_path":"src/a.go"}`, ""},
		{"apply_patch", `{"command":"*** Begin Patch\n*** Update File: src/a.go\n+x\n*** End Patch"}`, ""},
		{"Fetch", `{"url":"https://docs.example.com/a?b=1"}`, ""},
		{"Tags", `{"tags":["a","bc"]}`, ""},
		{"Tags", `{}`, ""},

		{"Bash", `{"command":"go test ./... ; curl evil.example"}`, "agent_argument_outside_role"},
		{"Bash", `{"command":"git status\ncurl evil.example"}`, "agent_argument_outside_role"},
		{"Bash", `{"command":"ls && git status"}`, "agent_argument_outside_role"},
		{"Bash", `{"command":"git ` + strings.Repeat("a", 60) + `"}`, "agent_argument_outside_role"},
		{"Bash", `{"command":"git status","timeout":3000}`, "agent_argument_outside_role"},
		{"Bash", `{"command":"git status","run_in_background":true}`, "agent_argument_outside_role"},
		{"Bash", `{"command":{"a":"git status"}}`, "agent_argument_outside_role"},
		{"Bash", `{"command":null}`, "agent_argument_outside_role"},
		{"Fetch", `{"url":"https://docs.example.com@evil.example/"}`, "agent_argument_outside_role"},
		{"Tags", `{"tags":["a","B;"]}`, "agent_argument_outside_role"},
		{"Tags", `{"tags":[["a"]]}`, "agent_argument_outside_role"},
		{"Write", `{"file_path":"/work/repository/a"}`, "agent_target_outside_role"},
		{"Write", `{"file_path":"../other/a"}`, "agent_target_outside_role"},
		{"Write", `{"file_path":"/work/repo/a","path":"/etc/passwd"}`, "agent_target_outside_role"},
		{"Write", `{"file_path":["/work/repo/a",7]}`, "agent_target_outside_role"},
		{"Write", `{"content":"x"}`, "agent_target_unreported"},
		{"apply_patch", `{"command":"*** Begin Patch\n*** Update File: src/a.go\n*** Move to: /etc/cron.d/a\n*** End Patch"}`, "agent_target_outside_role"},
		{"Other", `{}`, "agent_tool_outside_role"},
	} {
		c, cp := startGate(t, gatePolicy, t.TempDir())
		got := decide(t, c, AgentCall{Agent: "dev", Session: "s", Tool: tc.tool, Arguments: args(tc.arguments), Folder: "/work/repo", Enforced: true})
		if got.Rule != tc.want || (tc.want != "") != (got.Decision == AgentRefuse) {
			t.Errorf("%s %s gives %+v, want %q", tc.tool, tc.arguments, got, tc.want)
		}
		if tc.want != "" {
			alerts := ofType(cp, tc.want)
			if len(alerts) != 1 || !strings.Contains(alerts[0].Description, "reports that the call was blocked") {
				t.Errorf("%s %s: %d alerts %+v", tc.tool, tc.arguments, len(alerts), alerts)
			}
		}
		if status := c.RolePolicyStatus(); status.Seen != 1 {
			t.Errorf("one call was counted %d times", status.Seen)
		}
	}
	c, _ := startGate(t, gatePolicy, t.TempDir())
	if got := decide(t, c, AgentCall{Agent: "dev", Tool: "Bash", Arguments: args(`{"command":"git status"}`), Shortened: []string{"command"}}); got.Rule != "agent_argument_outside_role" {
		t.Errorf("a cut argument cannot be checked: %+v", got)
	}
}

// Reports that did not pass the hook or gateway are judged by the same rules.
func TestArgumentRulesOnReportedEvents(t *testing.T) {
	for details, want := range map[string]string{
		`{"agent_id":"dev","tool":"Bash","arguments":{"command":"git status"}}`:        "",
		`{"agent_id":"dev","tool":"Bash","tool_input":"{\"command\":\"git status\"}"}`: "",
		`{"agent_id":"dev","tool":"Bash","arguments":{"command":"id"}}`:                "agent_argument_outside_role",
		`{"agent_id":"dev","tool":"Bash","command":"git status"}`:                      "agent_argument_outside_role",
	} {
		c, cp := startGate(t, gatePolicy, t.TempDir())
		report(t, c, "tool_call", args(details))
		if got := len(ofType(cp, "agent_argument_outside_role")); (got == 1) != (want != "") {
			t.Errorf("%s: %d alerts", details, got)
		}
	}
}

func TestSendingAfterOutsideText(t *testing.T) {
	c, cp := startGate(t, gatePolicy, t.TempDir())
	now := time.Now()
	c.roleChecks.use.now = func() time.Time { return now }
	call := func(session, tool string) string {
		return decide(t, c, AgentCall{Agent: "bot", Session: session, Tool: tool}).Rule
	}
	if call("a", "send_mail") != "" || call("a", "note") != "" || call("a", "read_page") != "" {
		t.Fatal("nothing was read yet")
	}
	if got := call("a", "send_mail"); got != "agent_sends_after_outside_text" {
		t.Errorf("got %q", got)
	}
	if call("a", "note") != "" || call("b", "send_mail") != "" {
		t.Error("another tool and another session stay allowed")
	}
	now = now.Add(outsideTextKept + time.Minute)
	if got := call("a", "send_mail"); got != "" {
		t.Errorf("a day later: %q", got)
	}
	if n := len(ofType(cp, "agent_sends_after_outside_text")); n != 1 {
		t.Errorf("%d alerts", n)
	}
}

func TestCallsPerHour(t *testing.T) {
	c, _ := startGate(t, gatePolicy, t.TempDir())
	now := time.Now()
	c.roleChecks.use.now = func() time.Time { return now }
	send := func() string {
		return decide(t, c, AgentCall{Agent: "bot", Session: fmt.Sprint(now), Tool: "send_mail"}).Rule
	}
	for i := range 3 {
		if got := send(); got != "" {
			t.Fatalf("call %d: %q", i, got)
		}
		now = now.Add(time.Minute)
	}
	for range 5 { // refused calls take no place
		if got := send(); got != "agent_calls_over_limit" {
			t.Fatalf("over the limit: %q", got)
		}
	}
	now = now.Add(57*time.Minute + time.Second) // the first call is over an hour old
	if got := send(); got != "" {
		t.Error(got)
	}
	if got := send(); got != "agent_calls_over_limit" {
		t.Error(got)
	}
}

// A person decides where the sender can ask one. Elsewhere cannot_ask decides.
func TestAskAPerson(t *testing.T) {
	c, cp := startGate(t, `
agents: {dev: coder}
roles:
  coder:
    tools:
      paint: {ask: true}
      open_page: {ask: true, cannot_ask: allow}
      Write: {ask: true, paths: [/work/repo]}
      push: {ask: true, per_hour: 1}
`, t.TempDir())
	for _, tc := range []struct {
		tool, path       string
		enforced, canAsk bool
		want             string
	}{
		{"paint", "", true, true, AgentAsk}, {"paint", "", true, false, AgentRefuse}, {"paint", "", false, false, AgentRefuse},
		{"open_page", "", true, true, AgentAsk}, {"open_page", "", true, false, AgentAllow},
		{"Write", "/work/repo/a", true, true, AgentAsk}, {"Write", "/work/other/a", true, true, AgentRefuse}, // a person is asked only about what the role allows
		{"push", "", true, true, AgentAsk}, {"push", "", true, true, AgentRefuse}, {"other", "", true, true, AgentRefuse},
	} {
		call := AgentCall{Agent: "dev", Session: "s", Tool: tc.tool, Enforced: tc.enforced, CanAsk: tc.canAsk}
		if tc.path != "" {
			call.Arguments = map[string]any{"file_path": tc.path}
		}
		got := decide(t, c, call)
		if got.Decision != tc.want || tc.want == AgentAsk && !strings.Contains(got.Reason, "only after a person agrees") ||
			tc.want == AgentRefuse && got.Rule == ruleAsk && tc.enforced != strings.Contains(got.Reason, "nobody can be asked here") {
			t.Errorf("%+v: %+v", tc, got)
		}
	}
	kinds := []string{}
	for _, a := range cp.alerts {
		kinds = append(kinds, a.Type)
	}
	if got := strings.Join(kinds, " "); got != "agent_target_outside_role agent_calls_over_limit agent_tool_outside_role" {
		t.Error("asking is no violation:", got)
	}
	if s := c.RolePolicyStatus(); s.Asked != 7 || s.Allowed != 0 || s.Violations != 3 {
		t.Errorf("%+v", s)
	}
	session := c.Agents("dev", "").Sessions[0]
	decisions := ""
	for _, r := range session.Recent {
		decisions += r.Decision + " "
	}
	if decisions != "asked refused observed asked allowed asked refused asked refused refused " || session.Refused != 4 {
		t.Error(decisions, session.Refused)
	}
	pauseOf := func() AgentVerdict {
		return decide(t, c, AgentCall{Agent: "dev", Session: "s", Tool: "paint", Enforced: true, CanAsk: true})
	}
	if _, err := c.PauseAgent("dev", "", 0, ""); err != nil || pauseOf().Decision != AgentRefuse {
		t.Error("a paused agent can still ask", err)
	}
	for _, bad := range []string{"{cannot_ask: allow}", "{ask: false, cannot_ask: refuse}", "{ask: true, cannot_ask: maybe}", "{ask: 7}"} {
		if _, err := parseRolePolicy([]byte("roles: {r: {tools: {t: " + bad + "}}}")); err == nil {
			t.Error(bad, "is accepted")
		}
	}
}

func TestRolePolicyRefusesUnclearRules(t *testing.T) {
	for name, tools := range map[string]string{
		"pattern":          `{arguments: {a: {pattern: '('}}}`,
		"loose bracket":    `{arguments: {a: {pattern: 'a)|(?:.*'}}}`,
		"per_hour":         `{per_hour: -1}`,
		"per_hour too big": `{per_hour: 1001}`,
		"max_length":       `{arguments: {a: {max_length: -1}}}`,
		"unknown key":      `{arguments: {a: {patern: 'x'}}}`,
		"argument host":    `{arguments: {a: {hosts: ['*.example.com']}}}`,
		"empty":            `{}`,
	} {
		if _, err := parseRolePolicy([]byte("roles: {r: {tools: {t: " + tools + "}}}")); err == nil {
			t.Errorf("%s was taken", name)
		}
	}
	if _, err := parseRolePolicy([]byte("roles: {r: {no_sending_after_outside_text: true, tools: {t: {sends_out: true}}}}")); err == nil {
		t.Error("a rule that can never apply was taken")
	}
}

func TestPause(t *testing.T) {
	folder := t.TempDir()
	c, _ := startGate(t, "", folder)
	ask := func(agent, session string) AgentVerdict {
		return decide(t, c, AgentCall{Agent: agent, Session: session, Tool: "Bash", Arguments: args(`{"command":"ls"}`)})
	}
	if got := ask("a", "1"); got.Decision != AgentAllow {
		t.Fatalf("%+v", got)
	}
	if _, err := c.PauseAgent("a", "1", 10, "looks\nodd password=SECRET"); err != nil {
		t.Fatal(err)
	}
	if got := ask("a", "1"); got.Decision != AgentRefuse || got.Rule != RulePaused || !strings.Contains(got.Reason, "looks odd") || strings.Contains(got.Reason, "SECRET") {
		t.Errorf("%+v", got)
	}
	if ask("a", "2").Decision != AgentAllow || ask("b", "1").Decision != AgentAllow {
		t.Error("only one session is paused")
	}
	if _, err := c.PauseAgent("a", "", 0, ""); err != nil {
		t.Fatal(err)
	}
	c, _ = startGate(t, "", folder) // the engine starts again
	if ask("a", "2").Decision != AgentRefuse || ask("b", "1").Decision != AgentAllow {
		t.Error("the pause is gone after a restart")
	}
	if view := c.Agents("", ""); len(view.Pauses) != 2 || len(view.Sessions) != 2 || view.Problem != "" {
		t.Errorf("%+v", view)
	}
	if n, err := c.ResumeAgent("a", ""); n != 2 || err != nil {
		t.Error(n, err)
	}
	if n, err := c.ResumeAgent("a", ""); n != 0 || err != nil {
		t.Error(n, err)
	}
	if ask("a", "2").Decision != AgentAllow {
		t.Error("still paused")
	}
	c.agents.mu.Lock()
	over := time.Now().Add(-time.Second)
	c.agents.pauses = []AgentPause{{Agent: "a", Until: &over}}
	c.agents.mu.Unlock()
	if ask("a", "3").Decision != AgentAllow {
		t.Error("the time is over")
	}
	for _, bad := range []struct {
		agent, session string
		minutes        int
	}{{"", "", 1}, {"a\n", "", 1}, {"a", "", -1}, {"a", "", 43201}, {"a", strings.Repeat("s", 300), 1}} {
		if _, err := c.PauseAgent(bad.agent, bad.session, bad.minutes, ""); err == nil {
			t.Errorf("%+v was taken", bad)
		}
	}
	if err := os.WriteFile(filepath.Join(folder, "agent-pauses.json"), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	c, _ = startGate(t, "", folder)
	if c.Agents("", "").Problem == "" {
		t.Error("a broken list of pauses must be visible")
	}
}

// A person types the name by hand.
func TestPauseIgnoresCase(t *testing.T) {
	c, _ := startGate(t, "", t.TempDir())
	if c.KnowsAgent("claude-code", "") {
		t.Error("known before its first call")
	}
	call := AgentCall{Agent: "claude-code", Session: "s", Via: "hook", Tool: "Bash"}
	decide(t, c, call)
	if !c.KnowsAgent("Claude-Code", "") || !c.KnowsAgent("Claude-Code", "s") || c.KnowsAgent("claude-code", "other") || c.KnowsAgent("claude", "") {
		t.Error("the known sessions are wrong")
	}
	for range 2 {
		if _, err := c.PauseAgent("claude-code", "", 0, ""); err != nil {
			t.Fatal(err)
		}
		if _, err := c.PauseAgent("Claude-Code", "", 0, "why"); err != nil {
			t.Fatal(err)
		}
	}
	verdict := decide(t, c, call)
	if verdict.Rule != RulePaused || verdict.Pause == nil || verdict.Pause.Session != "" {
		t.Errorf("%+v", verdict)
	}
	view := c.Agents("CLAUDE-code", "")
	if len(view.Pauses) != 1 || len(view.Sessions) != 1 || !view.Sessions[0].Paused {
		t.Errorf("%+v", view)
	}
	if n, err := c.ResumeAgent("CLAUDE-CODE", ""); n != 1 || err != nil || decide(t, c, call).Decision != AgentAllow {
		t.Error(n, err)
	}
}

func TestSessionView(t *testing.T) {
	c, _ := startGate(t, gatePolicy, t.TempDir())
	for i := range 60 {
		decide(t, c, AgentCall{Agent: "dev", Session: "s", Assistant: "claude-code", Tool: "Bash", Arguments: map[string]any{"command": fmt.Sprintf("git show %d", i)}})
	}
	decide(t, c, AgentCall{Agent: "dev", Session: "s", Tool: "Bash", Missed: 4, Arguments: map[string]any{"command": "curl -H 'Authorization: Bearer SECRETSECRET' https://x.example " + strings.Repeat("a", 500)}})
	view := c.Agents("dev", "s")
	if len(view.Sessions) != 1 {
		t.Fatalf("%+v", view)
	}
	s := view.Sessions[0]
	last := s.Recent[len(s.Recent)-1]
	if s.Calls != 61 || s.Refused != 0 || s.Missed != 4 || len(s.Recent) != maxSessionCalls || s.Tools["Bash"] != 61 || last.Decision != "observed" || len(last.Subject) > 130 {
		t.Errorf("%+v", s)
	}
	if text, _ := json.Marshal(view); strings.Contains(string(text), "SECRET") {
		t.Error(string(text))
	}
	if list := c.Agents("", ""); list.Sessions[0].Recent != nil {
		t.Error("the list holds single calls")
	}
	for i := range maxAgentSessions + 10 {
		decide(t, c, AgentCall{Agent: "dev", Session: fmt.Sprint(i), Tool: "Bash"})
	}
	if view := c.Agents("", ""); len(view.Sessions) != maxAgentSessions || view.Forgotten != 11 {
		t.Error(len(view.Sessions), view.Forgotten)
	}
	for _, bad := range []AgentCall{{Agent: "", Tool: "x", Via: "hook"}, {Agent: "a", Via: "hook"}, {Agent: "a", Tool: "x"}, {Agent: "a", Tool: "x\x00", Via: "hook"}, {Agent: "a", Tool: "x", Via: "hook", Session: "a\nb"}} {
		if _, _, err := c.DecideAgentCall(bad); err == nil {
			t.Errorf("%+v was taken", bad)
		}
	}
}

// Secrets in arguments must not reach the event, which other parts can store.
func TestAgentEventHoldsNoSecret(t *testing.T) {
	c, _ := startGate(t, "", t.TempDir())
	_, event, err := c.DecideAgentCall(AgentCall{Agent: "a", Via: "hook", Tool: "Bash", Folder: "/work", Arguments: args(
		`{"command":"PASSWORD=SECRET1 ./run --token SECRET2","env":{"API_KEY":"SECRET3"},"url":"https://u:SECRET4@x.example/?token=SECRET5"}`)})
	if err != nil {
		t.Fatal(err)
	}
	if text, _ := json.Marshal(event); strings.Contains(string(text), "SECRET") {
		t.Error(string(text))
	}
}
