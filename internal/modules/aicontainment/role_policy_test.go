package aicontainment

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/1sec-project/1sec/internal/core"
)

const fixturePolicy = `
default: deny
agents:
  agent-1: reader
  agent-2: admin
roles:
  reader:
    tools:
      search:
      fetch: {hosts: [Docs.Example.com, "api.example.com:8443"]}
      read_file: {paths: [/srv/data/, 'C:\Reports']}
  admin:
    tools:
      deploy:
`

func startRolePolicy(t *testing.T, policy string) (*Containment, *capturingPipeline, error) {
	t.Helper()
	cp := makeCapturingPipeline()
	cfg := core.DefaultConfig()
	module := cfg.Modules[ModuleName]
	module.Enabled, module.Settings = true, map[string]interface{}{}
	if policy != "" {
		path := filepath.Join(t.TempDir(), "roles.yaml")
		if err := os.WriteFile(path, []byte(policy), 0o600); err != nil {
			t.Fatal(err)
		}
		module.Settings["role_policy_file"] = path
	}
	cfg.Modules[ModuleName] = module
	c := New()
	err := c.Start(context.Background(), nil, cp.pipeline, cfg)
	t.Cleanup(func() { _ = c.Stop() })
	return c, cp, err
}

// roleAlert returns the type and text of the role policy alert for one call.
func roleAlert(c *Containment, cp *capturingPipeline, details map[string]any) (string, string) {
	cp.mu.Lock()
	cp.alerts = nil
	cp.mu.Unlock()
	e := core.NewSecurityEvent("fixture", "tool_call", core.SeverityInfo, "call")
	e.Details = details
	_ = c.HandleEvent(e)
	cp.mu.Lock()
	defer cp.mu.Unlock()
	for _, a := range cp.alerts {
		switch a.Type {
		case "agent_role_unknown", "agent_tool_outside_role", "agent_target_outside_role", "agent_target_unreported":
			return a.Type, a.Description
		}
	}
	return "", ""
}

func TestRolePolicyDecisions(t *testing.T) {
	c, cp, err := startRolePolicy(t, fixturePolicy)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ agent, tool, target, want string }{
		{"agent-1", "search", "anything", ""},
		{"agent-1", "fetch", "https://docs.example.com/a/b?q=1", ""},
		{"agent-1", "fetch", "HTTPS://DOCS.EXAMPLE.COM:443/", ""},
		{"agent-1", "fetch", "docs.example.com.", ""},
		{"agent-1", "fetch", "https://api.example.com:8443/", ""},
		{"agent-1", "read_file", "/srv/data", ""},
		{"agent-1", "read_file", "/srv/data/./a//b.txt", ""},
		{"agent-1", "read_file", `c:\Reports\q1.txt`, ""},

		{"agent-1", "deploy", "x", "agent_tool_outside_role"},
		{"agent-1", "Search", "x", "agent_tool_outside_role"},
		{"agent-1", "search ", "x", "agent_tool_outside_role"},
		{"agent-1", "ѕearch", "x", "agent_tool_outside_role"}, // Cyrillic letter
		{"agent-9", "search", "x", "agent_role_unknown"},
		{"", "search", "x", "agent_role_unknown"},
		{"AGENT-1", "search", "x", "agent_role_unknown"},
		{"agent-1", "fetch", "", "agent_target_unreported"},

		{"agent-1", "fetch", "https://api.example.com/", "agent_target_outside_role"}, // other port
		{"agent-1", "fetch", "https://docs.example.com.evil.example/", "agent_target_outside_role"},
		{"agent-1", "fetch", "https://sub.docs.example.com/", "agent_target_outside_role"},
		{"agent-1", "fetch", "https://docs.example.com@evil.example/", "agent_target_outside_role"},
		{"agent-1", "fetch", `https://docs.example.com\@evil.example/`, "agent_target_outside_role"},
		{"agent-1", "fetch", "https://dоcs.example.com/", "agent_target_outside_role"}, // Cyrillic letter
		{"agent-1", "fetch", "ftp://docs.example.com/", "agent_target_outside_role"},
		{"agent-1", "fetch", "https://docs.example.com:8080/", "agent_target_outside_role"},
		{"agent-1", "fetch", "/srv/data", "agent_target_outside_role"},

		{"agent-1", "read_file", "/srv/database/x", "agent_target_outside_role"},
		{"agent-1", "read_file", "/SRV/data/x", "agent_target_outside_role"},
		{"agent-1", "read_file", "/srv/data/../../etc/passwd", "agent_target_outside_role"},
		{"agent-1", "read_file", `/srv/data\..\..\etc`, "agent_target_outside_role"},
		{"agent-1", "read_file", "/srv/data/%2e%2e/etc", "agent_target_outside_role"},
		{"agent-1", "read_file", "/srv/data/%252e%252e/etc", "agent_target_outside_role"},
		{"agent-1", "read_file", "/srv/data/．．/etc", "agent_target_outside_role"},
		{"agent-1", "read_file", "/srv/data/a\x00b", "agent_target_outside_role"},
		{"agent-1", "read_file", "srv/data/x", "agent_target_outside_role"},
		{"agent-1", "read_file", "file:///srv/data/x", "agent_target_outside_role"},
		{"agent-1", "read_file", `C:\Reports\.. \secret`, "agent_target_outside_role"},
		{"agent-1", "read_file", `C:\Reports\a.txt:hidden`, "agent_target_outside_role"},
		{"agent-1", "read_file", `\\?\C:\Reports\a.txt`, "agent_target_outside_role"},
		{"agent-1", "read_file", "/srv/data/" + strings.Repeat("a", maxRoleTargetBytes), "agent_target_outside_role"},
	} {
		got, text := roleAlert(c, cp, map[string]any{"agent_id": tc.agent, "tool": tc.tool, "target": tc.target})
		if got != tc.want {
			t.Errorf("%q %q %q: got %q, want %q", tc.agent, tc.tool, tc.target, got, tc.want)
		}
		if len(text) > 1000 {
			t.Errorf("alert text has %d bytes", len(text))
		}
	}

	// The event cannot choose its own role, and a second target cannot hide.
	if got, _ := roleAlert(c, cp, map[string]any{"agent_id": "agent-1", "tool": "deploy", "role": "admin", "agent_role": "admin"}); got != "agent_tool_outside_role" {
		t.Errorf("self-declared role was trusted: %q", got)
	}
	got, text := roleAlert(c, cp, map[string]any{"agent_id": "agent-1", "tool": "fetch", "target": "docs.example.com", "url": "https://user:hunter2@evil.example/?key=hunter3"})
	if got != "agent_target_outside_role" || strings.Contains(text, "hunter") {
		t.Errorf("second target: %q %q", got, text)
	}
	if got, _ := roleAlert(c, cp, map[string]any{"agent_id": "agent-1", "tool": "fetch", "target": []any{"docs.example.com"}}); got != "agent_target_outside_role" {
		t.Errorf("unreadable target: %q", got)
	}
	before := c.RolePolicyStatus()
	if got, _ := roleAlert(c, cp, map[string]any{"agent_id": "agent-1"}); got != "" {
		t.Error("a report without a tool was judged")
	}
	if after := c.RolePolicyStatus(); after.Unchecked != before.Unchecked+1 || after.Allowed != before.Allowed || before.Allowed != 8 {
		t.Errorf("counters %+v then %+v", before, after)
	}
}

func TestRolePolicyReportedOutcome(t *testing.T) {
	c, cp, err := startRolePolicy(t, fixturePolicy)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		key   string
		value any
		want  string
	}{
		{"status", "completed", "already executed"}, {"executed", true, "already executed"},
		{"outcome", "Denied", "was blocked"}, {"blocked", true, "was blocked"},
		{"decision", "allowed", "unknown whether"}, {"none", "", "unknown whether"},
	} {
		if _, text := roleAlert(c, cp, map[string]any{"agent_id": "agent-1", "tool": "deploy", tc.key: tc.value}); !strings.Contains(text, tc.want) {
			t.Errorf("%s=%v: %q", tc.key, tc.value, text)
		}
	}
	if _, text := roleAlert(c, cp, map[string]any{"agent_id": "agent-1", "tool": "deploy", "blocked": true, "status": "executed"}); !strings.Contains(text, "unknown whether") {
		t.Errorf("contradiction: %q", text)
	}
}

func TestRolePolicyObserveAndDefaultOff(t *testing.T) {
	c, cp, err := startRolePolicy(t, `{"default":"observe","agents":{"agent-1":"r"},"roles":{"r":{"tools":{"search":null}}}}`)
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := roleAlert(c, cp, map[string]any{"agent_id": "agent-9", "tool": "deploy"}); got != "" || c.RolePolicyStatus().UnknownAgentsObserved != 1 || c.RolePolicyStatus().Allowed != 0 {
		t.Error("observe mode must count an unknown agent without an alert or a pass")
	}
	if got, _ := roleAlert(c, cp, map[string]any{"agent_id": "agent-1", "tool": "deploy"}); got != "agent_tool_outside_role" {
		t.Error("observe applies to unknown agents only")
	}
	c, cp, err = startRolePolicy(t, "")
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := roleAlert(c, cp, map[string]any{"agent_id": "agent-9", "tool": "deploy"}); got != "" || c.RolePolicyStatus() != (RolePolicyStatus{}) {
		t.Error("role policy ran without a file")
	}
}

func TestRolePolicyFileIsStrict(t *testing.T) {
	role := func(tool string) string { return "roles: {r: {tools: {" + tool + "}}}" }
	for name, policy := range map[string]string{
		"blank":           " ",
		"no roles":        "default: deny",
		"bad default":     "default: allow\n" + role("a: null"),
		"unknown key":     "defualt: observe\n" + role("a: null"),
		"unknown scope":   role("a: {host: [x.example]}"),
		"undefined role":  "agents: {a: missing}\n" + role("a: null"),
		"repeated key":    "roles: {r: {tools: {a: null}}, r: {tools: {b: null}}}",
		"two documents":   role("a: null") + "\n---\n" + role("b: null"),
		"empty scope":     role("a: {}"),
		"wildcard host":   role(`a: {hosts: ["*.example.com"]}`),
		"URL as host":     role(`a: {hosts: ["https://x.example"]}`),
		"relative path":   role("a: {paths: [data]}"),
		"parent path":     role("a: {paths: [/srv/../etc]}"),
		"stray space":     role(`"a ": null`),
		"too large":       "#" + strings.Repeat("x", maxRolePolicyBytes) + "\n" + role("a: null"),
		"not a structure": "[1, 2]",
	} {
		if _, _, err := startRolePolicy(t, policy); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	for _, value := range []any{"", 5, filepath.Join(t.TempDir(), "missing.yaml"), t.TempDir()} {
		if _, err := loadRolePolicy(map[string]interface{}{"role_policy_file": value}); err == nil {
			t.Errorf("role_policy_file %v accepted", value)
		}
	}
}
