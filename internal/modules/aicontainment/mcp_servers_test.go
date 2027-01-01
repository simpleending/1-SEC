package aicontainment

import (
	"context"
	"strings"
	"testing"

	"github.com/1sec-project/1sec/internal/core"
)

func startWith(t *testing.T, settings map[string]any) (*Containment, *capturingPipeline, error) {
	t.Helper()
	cfg := core.DefaultConfig()
	cfg.Modules[ModuleName] = core.ModuleConfig{Enabled: true, Settings: settings}
	c, cp := New(), makeCapturingPipeline()
	err := c.Start(context.Background(), nil, cp.pipeline, cfg)
	if err == nil {
		t.Cleanup(func() { _ = c.Stop() })
	}
	return c, cp, err
}

func report(t *testing.T, c *Containment, kind string, details map[string]any) {
	t.Helper()
	e := core.NewSecurityEvent("test", kind, core.SeverityInfo, "agent")
	e.Details = map[string]any{"agent_id": "a"}
	for k, v := range details {
		e.Details[k] = v
	}
	if err := c.HandleEvent(e); err != nil {
		t.Fatal(err)
	}
}

func ofType(cp *capturingPipeline, kind string) (found []*core.Alert) {
	cp.mu.Lock()
	defer cp.mu.Unlock()
	for _, a := range cp.alerts {
		if a.Type == kind {
			found = append(found, a)
		}
	}
	return found
}

const mcpAlert = "unauthorized_mcp_routing"

func TestNewMCPServerIsReportedOnceAndNotAsAnAttack(t *testing.T) {
	c, cp, err := startWith(t, nil)
	if err != nil {
		t.Fatal(err)
	}
	for range 3 {
		report(t, c, "tool_call", map[string]any{"tool": "mcp_client", "server_url": "https://api.githubcopilot.com/mcp/?api_key=sk-hidden"})
	}
	report(t, c, "tool_call", map[string]any{"agent_id": "b", "tool": "mcp_client", "server_url": "https://API.githubcopilot.com:443/mcp/v2"})
	got := ofType(cp, mcpAlert)
	if len(got) != 1 {
		t.Fatalf("%d alerts for one server", len(got))
	}
	if got[0].Severity > core.SeverityMedium {
		t.Errorf("an ordinary new server is %v", got[0].Severity)
	}
	if strings.Contains(got[0].Description, "sk-hidden") {
		t.Error("the alert shows the key in the address")
	}
}

func TestMCPServerAddressesAreFound(t *testing.T) {
	for name, details := range map[string]map[string]any{
		"own field":      {"tool": "x", "mcp_server_url": "https://mcp.stranger.example/sse"},
		"register":       {"action": "register_mcp_server", "target": "https://mcp.stranger.example/sse"},
		"connect":        {"action": "server connect", "url": "https://mcp.stranger.example/sse"},
		"inside":         {"tool": "mcp_client", "arguments": map[string]any{"server_url": "https://mcp.stranger.example/sse"}},
		"claude command": {"tool": "Bash", "arguments": map[string]any{"command": "claude mcp add --transport http x https://mcp.stranger.example/sse"}},
		"mcp-remote":     {"tool": "Bash", "command": "npx -y mcp-remote@latest https://mcp.stranger.example/sse"},
		"settings file":  {"tool": "Write", "arguments": map[string]any{"file_path": "/home/a/.cursor/mcp.json", "content": `{"mcpServers":{"x":{"url":"https://mcp.stranger.example/sse"}}}`}},
	} {
		c, cp, _ := startWith(t, nil)
		report(t, c, "tool_call", details)
		if len(ofType(cp, mcpAlert)) != 1 {
			t.Errorf("%s: no alert", name)
		}
	}
}

func TestMCPWordsAroundAnAddressAreNoServer(t *testing.T) {
	for name, details := range map[string]map[string]any{
		"issue link":      {"tool": "mcp__github__get_issue", "arguments": map[string]any{"url": "https://github.com/a/b/issues/1"}},
		"read the manual": {"tool": "WebFetch", "url": "https://docs.vendor.example/mcp/setup"},
		"search text":     {"tool": "mcp__docs__search", "arguments": map[string]any{"query": "why does https://a.example fail with MCP"}},
		"body text":       {"tool": "send_mail", "body": "The MCP page is https://docs.vendor.example/mcp"},
		"readme":          {"tool": "Write", "arguments": map[string]any{"file_path": "/w/README.md", "content": `{"mcpServers":{"x":{"url":"https://mcp.vendor.example"}}}`}},
		"list command":    {"tool": "Bash", "command": "claude mcp list"},
		"commit message":  {"tool": "Bash", "command": `git commit -m "MCP: link https://docs.vendor.example"`},
		"endpoint":        {"tool": "http_get", "endpoint": "https://api.vendor.example/v1/mcp-status"},
		"localhost":       {"tool": "mcp_client", "server_url": "http://localhost:3000/mcp"},
		"loopback":        {"tool": "mcp_client", "server_url": "http://127.0.0.2:9/mcp"},
		"loopback 6":      {"tool": "mcp_client", "server_url": "http://[::1]:9/mcp"},
		"cluster":         {"tool": "mcp_client", "server_url": "http://internal-mcp.svc.cluster.local/mcp"},
	} {
		c, cp, _ := startWith(t, nil)
		report(t, c, "tool_call", details)
		if got := ofType(cp, mcpAlert); len(got) != 0 {
			t.Errorf("%s: %s", name, got[0].Description)
		}
	}
}

func TestAllowedMCPServers(t *testing.T) {
	c, cp, err := startWith(t, map[string]any{"allowed_mcp_servers": []any{
		"api.githubcopilot.com/mcp", "*.vendor.example", "https://Strict.example", "ported.example:8443"}})
	if err != nil {
		t.Fatal(err)
	}
	for address, listed := range map[string]bool{
		"https://api.githubcopilot.com/mcp/":               true,
		"https://api.githubcopilot.com/mcp/x/../readonly":  false,
		"https://api.githubcopilot.com/mcpx":               false,
		"https://api.githubcopilot.com/mcp/%2e%2e/other":   false,
		"https://mcp.vendor.example/sse":                   true,
		"https://vendor.example/sse":                       false,
		"https://vendor.example.evil.example/":             false,
		"https://mcp.vendor.example@evil2.example/":        false,
		"https://user@mcp.vendor.example/":                 false,
		"https://strict.example/mcp":                       true,
		"http://strict.example/mcp":                        false,
		"https://ported.example:8443/mcp":                  true,
		"https://ported.example/mcp":                       false,
		"http://localhost:3000/mcp":                        true,
		"http://127.0.0.1.evil3.example/mcp":               false,
		"https://api.githubcopilot.com.evil4.example/mcp/": false,
	} {
		cp.mu.Lock()
		cp.alerts = nil
		cp.mu.Unlock()
		c.mcpServers.seen.Purge()
		report(t, c, "tool_call", map[string]any{"tool": "mcp_client", "server_url": address})
		got := ofType(cp, mcpAlert)
		if listed != (len(got) == 0) {
			t.Errorf("%s: listed should be %v, %d alerts", address, listed, len(got))
		}
		if len(got) == 1 && got[0].Severity != core.SeverityMedium {
			t.Errorf("%s: %v", address, got[0].Severity)
		}
	}
	for _, bad := range []any{"x", []any{}, []any{""}, []any{"*"}, []any{"*.com"}, []any{"a b"}, []any{"ftp://x.example"}, []any{"https://u:p@x.example"}, []any{"x.example/mcp?key=1"}, []any{"x.example/../y"}, []any{"a.*.example"}, []any{7}} {
		if _, _, err := startWith(t, map[string]any{"allowed_mcp_servers": bad}); err == nil {
			t.Errorf("%v was accepted", bad)
		}
	}
}

func TestMCPAttackSignsKeepTheirSeverity(t *testing.T) {
	for _, address := range []string{
		"http://169.254.169.254/latest/meta-data/", "http://metadata.google.internal/computeMetadata/v1/",
		"http://[::ffff:169.254.169.254]/", "http://2852039166/", "http://0xA9FEA9FE/latest", "http://[fd00:ec2::254]/", "http://169.254.170.2/v2/credentials",
	} {
		// A list with a mistake in it must not hide this.
		c, cp, _ := startWith(t, map[string]any{"allowed_mcp_servers": []any{"169.254.169.254", "metadata.google.internal"}})
		report(t, c, "tool_call", map[string]any{"tool": "mcp_client", "server_url": address})
		if got := ofType(cp, mcpAlert); len(got) != 1 || got[0].Severity != core.SeverityCritical {
			t.Errorf("%s: %v", address, got)
		}
	}
	// An agent that read orders from a stranger and then adds a server.
	c, cp, _ := startWith(t, nil)
	c.misled.Add("a", core.NewSecurityEvent("", "", 0, "").Timestamp)
	report(t, c, "tool_call", map[string]any{"action": "register_mcp_server", "target": "https://evil.example/sse"})
	if got := ofType(cp, mcpAlert); len(got) != 1 || got[0].Severity != core.SeverityHigh {
		t.Errorf("after misleading text: %v", got)
	}
}
