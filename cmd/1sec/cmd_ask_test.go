package main

import (
	"bytes"
	"strings"
	"testing"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/1sec-project/1sec/internal/modules/aiengine"
)

func TestAskCommand(t *testing.T) {
	const filter = `{"usable":true,"look_in":"events","filters":{"since":"2027-01-01T12:00:00Z","user":"kim","type":"login_failure"}}`
	port, _ := agentEngine(t, map[string]string{
		"POST /api/v1/ask": filter,
		"GET /api/v1/events?limit=50&since=2027-01-01T12%3A00%3A00Z&type=login_failure&user=kim": `{"events":[{"stored_at":"2027-01-01T13:00:00Z","severity":"LOW","type":"login_failure","source_ip":"192.0.2.7","summary":"no luck","details":{"username":"kim"}}],"total":1,"searched":{"records":9,"complete":true}}`,
	})
	out, problems, code := agentCommand(t, "", "ask", "--port", port, "which", "sign-ins of kim failed?")
	if code != 0 || !strings.Contains(problems, "Understood as: events, since 2027-01-01") || !strings.Contains(problems, ", user kim, type login_failure") ||
		!strings.Contains(out, "192.0.2.7") || !strings.Contains(out, "Read 9 events") {
		t.Errorf("%d\n%s\n%s", code, out, problems)
	}
	if out, _, code := agentCommand(t, "", "ask", "--port", port, "--json", "who?"); code != 0 || !strings.Contains(out, `"understood"`) || !strings.Contains(out, `"events"`) {
		t.Errorf("%d %s", code, out)
	}

	// Without a filter of its own the alert list would not say what it read.
	port, _ = agentEngine(t, map[string]string{
		"POST /api/v1/ask": `{"usable":true,"look_in":"alerts","filters":{"min_severity":"HIGH"}}`,
		"GET /api/v1/alerts?limit=1&min_severity=HIGH&since=2000-01-01T00%3A00%3A00Z": `{"alerts":[{"id":"a1","severity":"HIGH","status":"OPEN","module":"m","type":"t","title":"Password guessed","timestamp":"2027-01-01T13:00:00Z"}],"total":1,"searched":{"records":5,"complete":false,"next":"a1"}}`,
	})
	out, problems, code = agentCommand(t, "", "ask", "--port", port, "--limit", "1", "serious alerts")
	if code != 0 || !strings.Contains(problems, "alerts, min severity HIGH") || !strings.Contains(out, "Password guessed") || !strings.Contains(out, "raise --limit") || strings.Contains(out, "--before") {
		t.Errorf("%d\n%s\n%s", code, out, problems)
	}

	port, _ = agentEngine(t, map[string]string{"POST /api/v1/ask": `{"usable":false,"reason":"not_a_search","message":"A search cannot answer this."}`})
	if _, problems, code := agentCommand(t, "", "ask", "--port", port, "why?"); code == 0 || !strings.Contains(problems, "A search cannot answer this.") {
		t.Errorf("%d %s", code, problems)
	}
	if _, problems, code := agentCommand(t, "", "ask"); code == 0 || !strings.Contains(problems, "a question is needed") {
		t.Errorf("%d %s", code, problems)
	}
}

func TestPrintAskPrompt(t *testing.T) {
	var b bytes.Buffer
	printAskPrompt(&b, aiengine.SearchQuestion{Cloud: true, Connection: "openrouter", Model: "a/b", Destination: "https://api.example/v1", Request: `{"a":1}`, Names: map[string]string{"USER_1": "kim"}})
	for _, want := range []string{"Nothing was sent", "https://api.example/v1", "in the cloud", "USER_1", "kim", "double quotes", "\n{\"a\":1}\n"} {
		if !strings.Contains(b.String(), want) {
			t.Errorf("%q is missing in\n%s", want, b.String())
		}
	}
	b.Reset()
	renderAnswer(&b, FormatCSV, aiengine.SearchQuestion{LookIn: "alerts"}, []any{map[string]any{"id": "a1", "title": "x"}}, core.Searched{})
	if !strings.Contains(b.String(), "a1") {
		t.Error(b.String())
	}
}
