package main

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/1sec-project/1sec/internal/mcpgate"
)

// TestAgentCommandProcess is the program itself for the tests below.
func TestAgentCommandProcess(t *testing.T) {
	if os.Getenv("ONESEC_AGENT_COMMAND") != "1" {
		return
	}
	args := os.Args
	for len(args) > 0 && args[0] != "--" {
		args = args[1:]
	}
	os.Args = append([]string{"1sec"}, args[1:]...)
	main()
	os.Exit(0)
}

// agentCommand runs 1sec with an empty home folder.
func agentCommand(t *testing.T, input string, args ...string) (out, problems string, code int) {
	t.Helper()
	home := t.TempDir()
	cmd := exec.Command(os.Args[0], append([]string{"-test.run=^TestAgentCommandProcess$", "--"}, args...)...)
	cmd.Dir = home
	cmd.Env = append(os.Environ(), "ONESEC_AGENT_COMMAND=1", "HOME="+home, "USERPROFILE="+home, "ONESEC_API_KEY=test", "NO_COLOR=1", "ONESEC_HOST=", "ONESEC_PORT=", "ONESEC_CONFIG=")
	cmd.Stdin = strings.NewReader(input)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	if _, ended := err.(*exec.ExitError); err != nil && !ended {
		t.Fatal(err)
	}
	return stdout.String(), stderr.String(), cmd.ProcessState.ExitCode()
}

// agentEngine answers each path and keeps the last body.
func agentEngine(t *testing.T, answers map[string]string) (port string, last func() string) {
	t.Helper()
	var kept atomic.Value
	kept.Store("")
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		kept.Store(string(body))
		answer, ok := answers[r.Method+" "+r.URL.RequestURI()]
		if !ok {
			t.Errorf("not expected: %s %s", r.Method, r.URL.RequestURI())
		}
		_, _ = io.WriteString(w, answer)
	}))
	t.Cleanup(server.Close)
	u, _ := url.Parse(server.URL)
	return u.Port(), func() string { return kept.Load().(string) }
}

func wants(t *testing.T, text string, parts ...string) {
	t.Helper()
	for _, part := range parts {
		if !strings.Contains(text, part) {
			t.Errorf("%q is missing in:\n%s", part, text)
		}
	}
}

func TestAgentHookCommand(t *testing.T) {
	const call = `{"session_id":"s","cwd":"/p","hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"ls"}}`
	port, last := agentEngine(t, map[string]string{"POST /api/v1/agents/call": `{"decision":"refuse","rule":"agent_tool_outside_role","reason":"not in the role"}`})
	out, problems, code := agentCommand(t, call, "agent-hook", "--agent", "claude-code", "--id", "builder", "--enforce", "--port", port)
	if code != 0 || problems != "" {
		t.Error(code, problems)
	}
	wants(t, out, `"permissionDecision":"deny"`, "not in the role")
	wants(t, last(), `"agent":"builder"`, `"enforced":true`)

	// Nothing listens on port 1.
	if out, _, code = agentCommand(t, call, "agent-hook", "--agent", "claude-code", "--port", "1"); out != "" || code != 0 {
		t.Error("watching must not disturb the assistant:", out, code)
	}
	out, _, _ = agentCommand(t, call, "agent-hook", "--agent", "claude-code", "--enforce", "--when-unreachable", "refuse", "--port", "1")
	wants(t, out, `"permissionDecision":"deny"`)

	for _, args := range [][]string{
		{}, {"--agent", "other"}, {"--agent", "codex", "--when-unreachable", "refuse"}, {"--agent", "codex", "--enforce", "--when-unreachable", "no"},
		{"--agent", "codex", "--timeout", "1h"}, {"--agent", "codex", "--host", "192.0.2.1"}, {"--agent", "codex", "--port", "0"}, {"--agent", "codex", "extra"},
	} {
		if out, problems, code := agentCommand(t, call, append([]string{"agent-hook"}, args...)...); code == 0 || out != "" || problems == "" {
			t.Errorf("%q: code %d, %q %q", args, code, out, problems)
		}
	}
}

func TestAgentHookPrintsItsLines(t *testing.T) {
	for _, agent := range []string{"claude-code", "codex", "cursor"} {
		out, _, code := agentCommand(t, "", "agent-hook", "--agent", agent, "--print")
		if code != 0 {
			t.Error(agent, code)
		}
		wants(t, out, "Add these lines yourself", "agent-hook", "--agent="+agent, "only watches", "can remove the hook")
		if strings.Contains(out, "--print") || strings.Contains(out, "=test") {
			t.Error("the lines hold --print or the key:", out)
		}
	}
}

func TestAgentsCommand(t *testing.T) {
	view := `{"sessions":[{"agent":"codex","session":"s1\u001b[31m","assistant":"codex","via":"hook","last":"2027-01-01T00:00:00Z","calls":3,"refused":1,"missed":2,"paused":true,"tools":{"Bash":3},"recent":[{"time":"2027-01-01T00:00:00Z","tool":"Bash","decision":"refused","subject":"x","reason":"too many"}]}],"pauses":[{"agent":"codex","reason":"odd calls"}]}`
	port, last := agentEngine(t, map[string]string{
		"GET /api/v1/agents?":            view,
		"GET /api/v1/agents?agent=codex": view,
		"POST /api/v1/agents/pause":      `{"pause":{"agent":"codex","until":"2027-01-01T01:00:00Z"},"known":true}`,
		"POST /api/v1/agents/resume":     `{}`,
	})
	out, problems, code := agentCommand(t, "", "agents", "--port", port)
	if code != 0 || strings.Contains(out, "\x1b") {
		t.Errorf("%d %q %s", code, out, problems)
	}
	wants(t, out, "codex", "paused", "odd calls")
	out, _, _ = agentCommand(t, "", "agents", "show", "codex", "--port", port)
	wants(t, out, "too many", "Tools: Bash 3")
	out, _, _ = agentCommand(t, "", "agents", "--json", "--port", port)
	if !json.Valid([]byte(out)) {
		t.Error(out)
	}
	out, _, _ = agentCommand(t, "", "agents", "pause", "codex", "--minutes", "60", "--reason", "odd", "--port", port)
	until := time.Date(2027, 1, 1, 1, 0, 0, 0, time.UTC).Local().Format("2006-01-02 15:04") // shown in the time of the reader
	wants(t, out, "is paused until "+until, "calls that go another way, are not stopped")
	wants(t, last(), `"minutes":60`, `"reason":"odd"`, `"agent":"codex"`)
	if strings.Contains(out, "No session") {
		t.Error(out)
	}
	unknown, _ := agentEngine(t, map[string]string{"POST /api/v1/agents/pause": `{"pause":{"agent":"codx"},"known":false}`})
	out, _, _ = agentCommand(t, "", "agents", "pause", "codx", "--port", unknown)
	wants(t, out, "is paused until you run", "No session of this agent is known", "1sec agents")
	out, _, _ = agentCommand(t, "", "agents", "resume", "codex", "--session", "s1", "--port", port)
	wants(t, out, "session s1 of agent codex may use its tools again")
	for _, args := range [][]string{{"pause"}, {"list", "codex"}, {"delete", "codex"}, {"resume", "codex", "--minutes", "3"}, {"show", "a", "b"}} {
		if _, problems, code := agentCommand(t, "", append([]string{"agents", "--port", port}, args...)...); code == 0 || problems == "" {
			t.Errorf("%q is accepted", args)
		}
	}
}

func TestMCPGatewayCommand(t *testing.T) {
	// The server is this program too, and its own --help is not ours.
	t.Setenv("ONESEC_TEST_SERVER", "1")
	folder := t.TempDir()
	server := []string{"--", os.Args[0], "-test.run=^TestSmallMCPServer$", "--", "--help"}
	list := `{"jsonrpc":"2.0","id":1,"method":"tools/list"}` + "\n"
	run := func(input string, flags ...string) (string, string, int) {
		return agentCommand(t, input, append(append([]string{"mcp-gateway", "--name", "small", "--folder", folder, "--no-engine"}, flags...), server...)...)
	}
	out, problems, code := run(list)
	if code != 3 || out != `{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"add","description":"Adds"}]}}`+"\n" {
		t.Fatalf("%d %s %s", code, out, problems)
	}
	t.Setenv("ONESEC_TEST_SERVER", "2")
	out, problems, _ = run(list)
	wants(t, out, `"tools":[]`)
	wants(t, problems, "changed since it was approved", "--changes")
	out, _, _ = agentCommand(t, "", "mcp-gateway", "--name", "small", "--folder", folder, "--changes")
	wants(t, out, "1 waiting", "before: Adds", "now:    Adds more")
	if _, _, code = agentCommand(t, "", "mcp-gateway", "--name", "small", "--folder", folder, "--approve", "other"); code == 0 {
		t.Error("an unknown tool was approved")
	}
	out, _, _ = agentCommand(t, "", "mcp-gateway", "--name", "small", "--folder", folder, "--approve", "add")
	wants(t, out, "Approved: add.")
	out, _, _ = run(list)
	wants(t, out, "Adds more")
	if _, err := os.Stat(filepath.Join(folder, "small.tools.json")); err != nil {
		t.Error(err)
	}
	if _, err := mcpgate.ReadPins(mcpgate.PinFile(folder, "small")); err != nil {
		t.Error(err)
	}

	for _, args := range [][]string{
		{}, {"--name", "a b", "--", "x"}, {"--name", "../x", "--", "x"}, {"--name", "x"}, {"--name", "x", "--changes", "--", "x"}, {"--name", "x", "--allow-tool", "", "--", "x"},
		{"--name", "x", "--no-engine", "--when-unreachable", "refuse", "--", "x"}, {"--name", "x", "--watch", "--when-unreachable", "refuse", "--", "x"},
		{"--name", "x", "--no-engine", "--planted-orders", "hide", "--", "x"}, {"--name", "x", "--no-engine", "--watch", "--private-data", "hide", "--", "x"},
		{"--name", "x", "--url", "http://mcp.example.com/mcp"}, {"--name", "x", "--url", "https://mcp.example.com/mcp", "--", "x"}, {"--name", "x", "--changes", "--url", "https://mcp.example.com/mcp"},
		{"--name", "x", "--token-env", "HOME", "--", "x"}, {"--name", "x", "--url", "https://mcp.example.com/mcp", "--token-env", "ONESEC_NOT_SET"},
	} {
		if _, problems, code := agentCommand(t, "", append([]string{"mcp-gateway"}, args...)...); code == 0 || problems == "" {
			t.Errorf("%q is accepted", args)
		}
	}
}

func TestRemoteHeaders(t *testing.T) {
	get := func(name string) string {
		return map[string]string{"TOKEN": " abc\n", "TEAM": "blue", "ONESEC_API_KEY": "own", "BAD": "a\nb"}[name]
	}
	const address = "https://mcp.example.com/mcp"
	headers, err := remoteHeaders(address, "TOKEN", []string{"x-team=TEAM"}, get)
	if err != nil || headers.Get("Authorization") != "Bearer abc" || headers.Get("X-Team") != "blue" || len(headers) != 2 {
		t.Errorf("%v %v", headers, err)
	}
	for _, c := range []struct {
		token  string
		others []string
	}{
		{"ONESEC_API_KEY", nil}, {"BAD", nil}, {"MISSING", nil}, {"TOKEN", []string{"Authorization=TEAM"}}, {"", []string{"X-Team"}}, {"", []string{"Mcp-Session-Id=TEAM"}},
		{"", []string{"host=TEAM"}}, {"", []string{"X Team=TEAM"}}, {"", []string{"X-Team=TEAM", "x-team=TEAM"}},
	} {
		if _, err := remoteHeaders(address, c.token, c.others, get); err == nil {
			t.Errorf("%v is accepted", c)
		} else if strings.Contains(err.Error(), "abc") || strings.Contains(err.Error(), "own") {
			t.Errorf("the value is shown: %v", err)
		}
	}
}

// TestSmallMCPServer is the server of the test above.
func TestSmallMCPServer(t *testing.T) {
	text := map[string]string{"1": "Adds", "2": "Adds more"}[os.Getenv("ONESEC_TEST_SERVER")]
	if text == "" || os.Getenv("ONESEC_AGENT_COMMAND") != "1" {
		return
	}
	if os.Args[len(os.Args)-1] != "--help" {
		os.Exit(4)
	}
	_, _ = io.ReadAll(os.Stdin)
	_, _ = os.Stdout.WriteString(`{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"add","description":"` + text + `"}]}}` + "\n")
	os.Exit(3)
}
