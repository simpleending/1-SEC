package aicontainment

import (
	"context"
	"crypto/sha256"
	"fmt"
	"testing"

	"github.com/1sec-project/1sec/internal/core"
)

func TestApprovedToolsFromSettings(t *testing.T) {
	const params = `{"query":"string"}`
	digest := fmt.Sprintf("%X", sha256.Sum256([]byte("Search the docs|"+params)))
	start := func(value any) (*Containment, *capturingPipeline, error) {
		cfg := core.DefaultConfig()
		cfg.Modules[ModuleName] = core.ModuleConfig{Enabled: true, Settings: map[string]any{"approved_tools": value}}
		c, cp := New(), makeCapturingPipeline()
		return c, cp, c.Start(context.Background(), nil, cp.pipeline, cfg)
	}
	c, cp, err := start(map[string]any{"search": digest})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Stop()
	register := func(tool, description string) {
		e := core.NewSecurityEvent("test", "tool_register", core.SeverityInfo, "tool")
		e.Details["tool_name"], e.Details["server_name"], e.Details["description"], e.Details["parameters"] = tool, "docs", description, params
		if err := c.HandleEvent(e); err != nil {
			t.Fatal(err)
		}
	}
	register("search", "Search the docs")
	if cp.count() != 0 {
		t.Fatal("the approved tool raised an alert")
	}
	register("deploy", "Deploy the site")
	register("deploy", "Deploy the site")
	if cp.count() != 1 || !cp.hasAlertType("mcp_tool_not_approved") {
		t.Fatalf("%d alerts for one unlisted tool", cp.count())
	}
	register("search", "Search every file")
	if !cp.hasAlertType("mcp_tool_tamper") {
		t.Fatal("a changed tool was not reported")
	}
	for _, bad := range []any{"x", map[string]any{"search": "123"}, map[string]any{"search": []any{digest, digest}}} {
		if c, _, err := start(bad); err == nil {
			c.Stop()
			t.Errorf("%v was accepted", bad)
		}
	}
}

// The gateway says itself what changed: it remembers over a restart.
func TestToolsFromTheGateway(t *testing.T) {
	c, cp := New(), makeCapturingPipeline()
	if err := c.Start(context.Background(), nil, cp.pipeline, core.DefaultConfig()); err != nil {
		t.Fatal(err)
	}
	defer c.Stop()
	send := func(server, description, before string) {
		e := core.NewSecurityEvent("1sec-gateway", "mcp_tool_list", core.SeverityInfo, "tool")
		e.Details["via"], e.Details["server_name"], e.Details["tool_name"], e.Details["description"] = "gateway", server, "read", description
		if before != "" {
			e.Details["changed_from"] = before
		}
		if err := c.HandleEvent(e); err != nil {
			t.Fatal(err)
		}
	}
	send("files", "Reads a file", "")
	send("mail", "Reads a mail", "")              // the same name on another server
	send("files", "Reads a file or a folder", "") // another version on another computer
	if cp.count() != 0 {
		t.Fatal("ordinary tools raised an alert")
	}
	send("files", "Reads any file", "abc")
	if cp.count() != 1 || !cp.hasAlertType("mcp_rug_pull") {
		t.Fatalf("%d alerts for a changed tool", cp.count())
	}
}
