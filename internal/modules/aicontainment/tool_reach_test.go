package aicontainment

import (
	"slices"
	"testing"

	"github.com/1sec-project/1sec/internal/core"
)

func TestToolReachIsNotHiddenBehindPadding(t *testing.T) {
	pad := func(n int) []any {
		out := make([]any, n)
		for i := range out {
			out[i] = map[string]any{"note": "x"}
		}
		return out
	}
	const erase = "rm -rf / --no-preserve-root"
	for name, details := range map[string]map[string]any{
		"plain field":        {"command": erase, "tool_args": pad(5000)},
		"after padding":      {"tool_args": append(pad(5000), map[string]any{"command": erase})},
		"split into words":   {"tool_args": map[string]any{"command": []any{"rm", "-rf", "/"}}},
		"command with args":  {"tool_args": map[string]any{"command": "rm", "args": []any{"-rf", "/"}}},
		"arguments as text":  {"arguments": `{"command":"rm -rf /"}`},
		"start of long text": {"command": erase + string(make([]byte, 200<<10))},
	} {
		e := core.NewSecurityEvent("test", "tool_call", core.SeverityInfo, "")
		e.Details = details
		if reach, _ := toolReach(e); !slices.ContainsFunc(reach, eraseAll.MatchString) {
			t.Errorf("%s: not seen", name)
		}
	}
	many := make([]any, 2*maxReach)
	for i := range many {
		many[i] = map[string]any{"path": "/srv/a"}
	}
	e := core.NewSecurityEvent("test", "tool_call", core.SeverityInfo, "")
	e.Details["tool_args"] = many
	if reach, all := toolReach(e); all || len(reach) != maxReach {
		t.Errorf("%d places read, all %v", len(reach), all)
	}
}
