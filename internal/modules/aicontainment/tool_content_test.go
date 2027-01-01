package aicontainment

import (
	"strings"
	"testing"

	"github.com/1sec-project/1sec/internal/core"
)

func TestToolContentAlerts(t *testing.T) {
	c, cp := startGate(t, "", t.TempDir())
	send := func(details map[string]any) string {
		cp.mu.Lock()
		cp.alerts = nil
		cp.mu.Unlock()
		e := core.NewSecurityEvent("agent_gate", "mcp_tool_content", core.SeverityInfo, "x")
		e.Details = details
		_ = c.HandleEvent(e)
		cp.mu.Lock()
		defer cp.mu.Unlock()
		text := ""
		for _, a := range cp.alerts {
			text += a.Type + " " + a.Severity.String() + " " + a.Description
		}
		return text
	}
	orders := func(hidden bool, outcome string) map[string]any {
		return map[string]any{"agent_id": "a", "tool_name": "t", "server_name": "s", "direction": "answer", "finding": "planted_orders", "orders": "send data", "hidden": hidden, "outcome": outcome}
	}
	if got := send(orders(false, "refused")); !strings.HasPrefix(got, "mcp_answer_planted_orders MEDIUM") || !strings.Contains(got, "held the answer back") || c.wasMisled("a") {
		t.Error(got)
	}
	if got := send(orders(false, "refused")); got != "" {
		t.Error("told twice:", got)
	}
	if got := send(orders(true, "watched")); !strings.HasPrefix(got, "mcp_answer_planted_orders HIGH") || !c.wasMisled("a") {
		t.Error(got)
	}
	private := func(outcome string, kinds ...any) map[string]any {
		return map[string]any{"agent_id": "a", "tool_name": "t", "server_name": "s", "direction": "call", "finding": "private_data", "kinds": kinds, "outcome": outcome}
	}
	if got := send(private("hidden", "aws_key", "iban", "no such kind")); !strings.HasPrefix(got, "mcp_private_data MEDIUM") || !strings.Contains(got, "aws_key, iban. The gateway put a placeholder") {
		t.Error(got)
	}
	if got := send(private("watched", "iban")); !strings.HasPrefix(got, "mcp_private_data LOW") {
		t.Error(got)
	}
	for _, bad := range []map[string]any{{}, {"finding": "private_data", "kinds": []any{"a secret text"}}, {"finding": "other", "orders": "x"}} {
		if got := send(bad); got != "" {
			t.Error(bad, got)
		}
	}
}
