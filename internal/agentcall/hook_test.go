package agentcall

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/1sec-project/1sec/internal/modules/aicontainment"
)

// engine answers every call the same way and keeps what it was asked.
func engine(t *testing.T, status int, answer string) (*Client, *[]aicontainment.AgentCall) {
	t.Helper()
	var calls []aicontainment.AgentCall
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var call aicontainment.AgentCall
		if r.URL.Path != "/api/v1/agents/call" || r.Header.Get("Authorization") != "Bearer k" || json.NewDecoder(r.Body).Decode(&call) != nil {
			w.WriteHeader(http.StatusTeapot)
			return
		}
		calls = append(calls, call)
		w.WriteHeader(status)
		_, _ = io.WriteString(w, answer)
	}))
	t.Cleanup(server.Close)
	return &Client{Base: server.URL, Key: "k", Timeout: 5 * time.Second, Missed: filepath.Join(t.TempDir(), "sub", "missed")}, &calls
}

// The inputs follow the examples on the makers' hook pages, January 2027.
var documented = []struct{ name, assistant, input, want string }{
	{"claude bash", ClaudeCode, `{"session_id":"abc123","transcript_path":"/home/u/.claude/projects/x/t.jsonl","cwd":"/home/u/my-project","permission_mode":"default","hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"npm test","description":"Run tests","timeout":120000},"tool_use_id":"toolu_01"}`,
		`{"agent":"claude-code","session":"abc123","assistant":"claude-code","via":"hook","tool":"Bash","arguments":{"command":"npm test","description":"Run tests","timeout":120000},"folder":"/home/u/my-project","enforced":true,"can_ask":true}`},
	{"claude helper with an MCP tool", ClaudeCode, `{"session_id":"abc","cwd":"/p","hook_event_name":"PreToolUse","tool_name":"mcp__files__read_file","tool_input":{"path":"/p/a"},"agent_id":"a1","agent_type":"Explore","mcp_server":{"name":"files","source":"user"}}`,
		`{"agent":"claude-code","session":"abc","subagent":"Explore a1","assistant":"claude-code","via":"hook","tool":"mcp__files__read_file","arguments":{"path":"/p/a"},"folder":"/p","enforced":true,"can_ask":true}`},
	{"codex bash", Codex, `{"session_id":"s","turn_id":"t","transcript_path":null,"cwd":"/p","hook_event_name":"PreToolUse","model":"gpt","permission_mode":"default","tool_name":"Bash","tool_input":{"command":"ls"},"tool_use_id":"c"}`,
		`{"agent":"codex","session":"s","assistant":"codex","via":"hook","tool":"Bash","arguments":{"command":"ls"},"folder":"/p","enforced":true}`},
	{"codex patch", Codex, `{"session_id":"s","cwd":"/p","hook_event_name":"PreToolUse","tool_name":"apply_patch","tool_input":"*** Begin Patch\n*** End Patch"}`,
		`{"agent":"codex","session":"s","assistant":"codex","via":"hook","tool":"apply_patch","arguments":{"input":"*** Begin Patch\n*** End Patch"},"folder":"/p","enforced":true}`},
	{"cursor shell", Cursor, `{"conversation_id":"conv","generation_id":"g","model":"m","hook_event_name":"preToolUse","cursor_version":"3","workspace_roots":["/p"],"user_email":"a@example.com","transcript_path":null,"tool_name":"Shell","tool_input":{"command":"npm install","working_directory":"/p"},"tool_use_id":"x","cwd":"/p","agent_message":"Installing"}`,
		`{"agent":"cursor","session":"conv","assistant":"cursor","via":"hook","tool":"Shell","arguments":{"command":"npm install","working_directory":"/p"},"folder":"/p","enforced":true}`},
	{"cursor MCP tool", Cursor, `{"conversation_id":"conv","hook_event_name":"beforeMCPExecution","workspace_roots":["/p"],"tool_name":"get_issue","tool_input":"{\"number\":4}","mcp_server_name":"github","url":"https://mcp.example/"}`,
		`{"agent":"cursor","session":"conv","assistant":"cursor","via":"hook","tool":"mcp__github__get_issue","arguments":{"number":4},"folder":"/p","enforced":true,"can_ask":true}`},
	{"cursor command", Cursor, "\ufeff" + `{"conversation_id":"conv","hook_event_name":"beforeShellExecution","command":"git status","cwd":"/p","sandbox":false}`,
		`{"agent":"cursor","session":"conv","assistant":"cursor","via":"hook","tool":"Shell","arguments":{"command":"git status"},"folder":"/p","enforced":true,"can_ask":true}`},
	{"cursor file", Cursor, `{"conversation_id":"conv","hook_event_name":"beforeReadFile","file_path":"/p/a","content":"private text","workspace_roots":["/p"]}`,
		`{"agent":"cursor","session":"conv","assistant":"cursor","via":"hook","tool":"Read","arguments":{"file_path":"/p/a"},"folder":"/p","enforced":true}`},
}

func TestDocumentedInputs(t *testing.T) {
	for _, tc := range documented {
		client, calls := engine(t, 200, `{"decision":"refuse","rule":"agent_tool_outside_role","reason":"not in the role."}`)
		hook := Hook{Assistant: tc.assistant, Enforce: true, Client: client}
		var out, problems bytes.Buffer
		if err := hook.Run(context.Background(), strings.NewReader(tc.input), &out, &problems); err != nil || problems.Len() > 0 {
			t.Fatal(tc.name, err, problems.String())
		}
		if len(*calls) != 1 {
			t.Fatalf("%s: %d calls, %s", tc.name, len(*calls), problems.String())
		}
		if got, _ := json.Marshal((*calls)[0]); string(got) != tc.want {
			t.Errorf("%s\n got %s\nwant %s", tc.name, got, tc.want)
		}
		const text = "Refused by 1-SEC: not in the role. Do not look for another way to do the same; tell the person."
		want := `{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":"` + text + `"}}`
		if tc.assistant == Cursor {
			want = `{"agent_message":"` + text + `","permission":"deny","user_message":"` + text + `"}`
		}
		if got := strings.TrimSpace(out.String()); got != want {
			t.Errorf("%s\n got %s\nwant %s", tc.name, got, want)
		}
	}
}

func TestWhenTheHookRefuses(t *testing.T) {
	const allow, refuse, paused = `{"decision":"allow"}`, `{"decision":"refuse","rule":"x","reason":"r"}`, `{"decision":"refuse","rule":"paused","reason":"r"}`
	for _, tc := range []struct {
		name                string
		status              int
		answer, input       string
		enforce, closed, no bool
	}{
		{"allowed", 200, allow, "", true, true, false},
		{"only watching", 200, refuse, "", false, false, false},
		{"refused", 200, refuse, "", true, false, true},
		{"paused while only watching", 200, paused, "", false, false, true},
		{"no right key", 403, "", "", true, false, false},
		{"no right key, closed", 403, "", "", true, true, true},
		{"engine in trouble", 500, "", "", true, true, true},
		{"call not judged", 400, "", "", true, false, true},
		{"call not judged, only watching", 400, "", "", false, false, false},
		{"another program", 200, "<html>", "", true, true, true},
		{"another program, open", 200, "{}", "", true, false, false},
		{"broken input", 200, allow, "{", true, false, true},
		{"broken input, only watching", 200, allow, "{", false, false, false},
		{"no tool", 200, allow, `{"hook_event_name":"PreToolUse"}`, true, true, true},
		{"no event named", 200, allow, `{"tool_name":"Bash","tool_input":{"command":"ls"}}`, true, false, true},
		{"no event named, only watching", 200, allow, `{"tool_name":"Bash"}`, false, false, false},
		{"unknown event with a tool", 200, allow, `{"hook_event_name":"BeforeTool","tool_name":"Bash"}`, true, false, true},
		{"unknown event with a command", 200, allow, `{"hook_event_name":"beforeRun","command":"ls"}`, true, false, true},
		{"unknown event with a file", 200, allow, `{"hook_event_name":"beforeTabFileRead","file_path":"/p"}`, true, false, true},
		{"after a tool", 200, refuse, `{"hook_event_name":"PostToolUse","tool_name":"Bash","tool_input":{}}`, true, true, false},
		{"after a command", 200, refuse, `{"hook_event_name":"afterShellExecution","command":"ls"}`, true, true, false},
		{"engine busy", 429, "", "", true, false, true},
		{"engine busy, only watching", 429, "", "", false, false, false},
		{"another event", 200, refuse, `{"hook_event_name":"Stop"}`, true, true, false},
	} {
		for _, assistant := range []string{ClaudeCode, Codex, Cursor} {
			client, _ := engine(t, tc.status, tc.answer)
			if tc.status == http.StatusTooManyRequests {
				client.Timeout = 400 * time.Millisecond
			}
			hook := Hook{Assistant: assistant, Enforce: tc.enforce, RefuseUnreachable: tc.closed, Client: client}
			input := tc.input
			if input == "" {
				input = documented[0].input
			}
			var out bytes.Buffer
			if err := hook.Run(context.Background(), strings.NewReader(input), &out, io.Discard); err != nil {
				t.Fatal(err)
			}
			if got := strings.Contains(out.String(), `"deny"`); got != tc.no {
				t.Errorf("%s, %s: %s", assistant, tc.name, out.String())
			}
			if !tc.no && (assistant == Cursor) != (strings.TrimSpace(out.String()) == `{"permission":"allow"}`) || !tc.no && assistant != Cursor && out.Len() > 0 {
				t.Errorf("%s, %s must leave the decision to the assistant: %q", assistant, tc.name, out.String())
			}
		}
	}
}

// "ask" goes only to an assistant and an event whose page documents it. An
// engine that answers it to another one is not followed blindly.
func TestTheHookAsksAPerson(t *testing.T) {
	const reason = "1-SEC: a person agrees."
	for _, tc := range documented {
		client, calls := engine(t, 200, `{"decision":"ask","reason":"a person agrees"}`)
		can := strings.Contains(tc.want, `"can_ask":true`)
		var out bytes.Buffer
		hook := Hook{Assistant: tc.assistant, Enforce: true, RefuseUnreachable: true, Client: client}
		if err := hook.Run(context.Background(), strings.NewReader(tc.input), &out, io.Discard); err != nil {
			t.Fatal(err)
		}
		want := `{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"ask","permissionDecisionReason":"` + reason + `"}}`
		if tc.assistant == Cursor {
			want = `{"agent_message":"` + reason + `","permission":"ask","user_message":"` + reason + `"}`
		}
		if got := strings.TrimSpace(out.String()); can && got != want || !can && !strings.Contains(got, `"deny"`) {
			t.Errorf("%s: %s", tc.name, got)
		}
		hook.Enforce, hook.RefuseUnreachable = false, false
		out.Reset()
		if err := hook.Run(context.Background(), strings.NewReader(tc.input), &out, io.Discard); err != nil || strings.Contains(out.String(), "ask") || (*calls)[1].CanAsk {
			t.Errorf("%s asks although it only watches: %s", tc.name, out.String())
		}
	}
}

func TestBusyEngineIsAskedAgain(t *testing.T) {
	asked := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if asked++; asked < 3 {
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		_, _ = io.WriteString(w, `{"decision":"allow"}`)
	}))
	defer server.Close()
	client := &Client{Base: server.URL, Key: "k", Timeout: 5 * time.Second}
	if verdict, err := client.Ask(context.Background(), aicontainment.AgentCall{Agent: "a"}); err != nil || verdict.Decision != "allow" || asked != 3 {
		t.Error(verdict, err, asked)
	}
}

// Each call is a new process, so a pause must be known from a file.
func TestPauseLastsWhileTheEngineIsAway(t *testing.T) {
	file := filepath.Join(t.TempDir(), "sub", "paused")
	run := func(status int, answer, session, id string) bool {
		t.Helper()
		client, _ := engine(t, status, answer)
		client.Pauses = file
		hook := Hook{Assistant: ClaudeCode, ID: id, Client: client}
		var out bytes.Buffer
		if err := hook.Run(context.Background(), strings.NewReader(`{"hook_event_name":"PreToolUse","tool_name":"Bash","session_id":"`+session+`"}`), &out, io.Discard); err != nil {
			t.Fatal(err)
		}
		return strings.Contains(out.String(), `"deny"`)
	}
	pause := func(more string) string {
		return `{"decision":"refuse","rule":"paused","reason":"odd","pause":{"agent":"A","since":"2027-01-01T00:00:00Z"` + more + `}}`
	}
	if run(500, "", "s", "a") {
		t.Error("refused without a pause")
	}
	run(200, pause(""), "s", "a")
	if !run(500, "", "another", "a") || !run(429, "", "s", "a") || run(500, "", "s", "b") {
		t.Error("the pause is for every session of this agent, and for no other agent")
	}
	if run(200, `{"decision":"allow"}`, "s", "a") || run(500, "", "s", "a") {
		t.Error("a lifted pause is still there")
	}
	run(200, pause(`,"session":"s"`), "s", "a")
	if !run(500, "", "s", "a") || run(500, "", "another", "a") {
		t.Error("the pause is for one session")
	}
	run(200, `{"decision":"allow"}`, "s", "a")
	run(200, pause(`,"until":"2020-01-01T00:00:00Z"`), "s", "a")
	if run(500, "", "s", "a") {
		t.Error("the pause is over")
	}
	if err := os.WriteFile(file, []byte("{"), 0o600); err != nil || run(500, "", "s", "a") || !run(200, pause(""), "s", "a") || !run(500, "", "s", "a") {
		t.Error("a broken file is not replaced", err)
	}
}

func TestMissedCallsAreCounted(t *testing.T) {
	client, calls := engine(t, 200, `{"decision":"allow"}`)
	base := client.Base
	client.Base = "http://127.0.0.1:1"
	for range 3 {
		if _, err := client.Ask(context.Background(), aicontainment.AgentCall{}); err == nil || strings.Contains(err.Error(), "dial") {
			t.Fatal(err)
		}
	}
	client.Base = base
	for range 2 {
		if _, err := client.Ask(context.Background(), aicontainment.AgentCall{}); err != nil {
			t.Fatal(err)
		}
	}
	if (*calls)[0].Missed != 3 || (*calls)[1].Missed != 0 {
		t.Errorf("%d and %d", (*calls)[0].Missed, (*calls)[1].Missed)
	}
	if left, _ := filepath.Glob(client.Missed + "*"); len(left) != 0 {
		t.Error(left)
	}
}

func TestLongArguments(t *testing.T) {
	client, calls := engine(t, 200, `{"decision":"allow"}`)
	many := map[string]any{"a": strings.Repeat("é", 50_000), "b": "short", "c": []any{strings.Repeat("x", 70_000)}}
	if _, err := client.Ask(context.Background(), aicontainment.AgentCall{Arguments: many}); err != nil {
		t.Fatal(err)
	}
	got := (*calls)[0]
	if fmt.Sprint(got.Shortened) != "[a c]" || got.Arguments["b"] != "short" || len(got.Arguments["a"].(string)) > maxArgument {
		t.Errorf("%v %d", got.Shortened, len(fmt.Sprint(got.Arguments["a"])))
	}
	for i := range 20 {
		many[fmt.Sprint(i)] = strings.Repeat("y", maxArgument)
	}
	if _, err := client.Ask(context.Background(), aicontainment.AgentCall{Arguments: many}); err != nil || (*calls)[1].Arguments != nil {
		t.Error("a call over the limit goes without arguments, which a rule on them refuses:", err)
	}
	hook := Hook{Assistant: Codex, Enforce: true, RefuseUnreachable: true, Client: client}
	var out bytes.Buffer
	if err := hook.Run(context.Background(), io.LimitReader(endless{}, maxHookInput+10), &out, io.Discard); err != nil || !strings.Contains(out.String(), "deny") {
		t.Error(err, out.String())
	}
}

type endless struct{}

func (endless) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = ' '
	}
	return len(p), nil
}

func TestPrintedSettings(t *testing.T) {
	for _, assistant := range []string{ClaudeCode, Codex, Cursor} {
		for _, program := range []string{"/usr/local/bin/1sec", `C:\Program Files\1sec\1sec.exe`} {
			lines, files, err := Settings(assistant, program, []string{"--agent=" + assistant, "--enforce=true"}, true)
			var v map[string]any
			if err != nil || len(files) < 2 || json.Unmarshal([]byte(lines), &v) != nil || v["hooks"] == nil || !strings.Contains(lines, "agent-hook") || !strings.Contains(lines, "--enforce=true") {
				t.Error(err, lines)
			}
			if closed := strings.Contains(lines, `"onFailure": "block"`) || strings.Contains(lines, `"failClosed": true`); closed != (assistant != Codex) {
				t.Error(lines)
			}
		}
	}
	if _, _, err := Settings("other", "x", nil, false); err == nil {
		t.Error("an unknown assistant was taken")
	}
}
