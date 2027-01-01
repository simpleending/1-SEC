package agentcall

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/1sec-project/1sec/internal/modules/aicontainment"
)

// The assistants whose hook pages were read in January 2027.
const (
	ClaudeCode = "claude-code"
	Codex      = "codex"
	Cursor     = "cursor"
)

const maxHookInput = 16 << 20

// Hook answers one hook call of an assistant.
type Hook struct {
	Assistant string
	ID        string // the agent in the role policy; empty: the assistant
	Enforce   bool   // refuse, or ask the person, when the engine says so
	// RefuseUnreachable refuses while the engine gives no answer.
	RefuseUnreachable bool
	Client            *Client
}

// hookInput holds the fields that the three assistants send before a tool runs.
type hookInput struct {
	SessionID      string          `json:"session_id"`
	ConversationID string          `json:"conversation_id"` // Cursor
	Event          string          `json:"hook_event_name"`
	Folder         string          `json:"cwd"`
	Roots          []string        `json:"workspace_roots"` // Cursor
	Tool           string          `json:"tool_name"`
	Input          json.RawMessage `json:"tool_input"`
	AgentID        string          `json:"agent_id"` // a helper of Claude Code
	AgentType      string          `json:"agent_type"`

	// The special events of Cursor.
	Command  string `json:"command"`
	Server   string `json:"mcp_server_name"`
	FilePath string `json:"file_path"`
}

// quiet says if an event that the hook does not judge can be left alone: it
// comes after a call, or names none.
func (in *hookInput) quiet() bool {
	event := strings.ToLower(in.Event)
	if strings.HasPrefix(event, "post") || strings.HasPrefix(event, "after") {
		return true
	}
	return in.Tool == "" && in.Command == "" && len(in.Input) == 0 && !(strings.HasPrefix(event, "before") && in.FilePath != "")
}

var errNotBefore = errors.New("this event does not come before a tool call")

// parse turns the input into a call.
func (h *Hook) parse(data []byte) (aicontainment.AgentCall, error) {
	call := aicontainment.AgentCall{Agent: h.ID, Assistant: h.Assistant, Via: "hook", Enforced: h.Enforce}
	if call.Agent == "" {
		call.Agent = h.Assistant
	}
	var in hookInput
	if err := json.Unmarshal(bytes.TrimPrefix(data, []byte("\xef\xbb\xbf")), &in); err != nil {
		return call, errors.New("the hook input is not the expected JSON")
	}
	call.Session, call.Folder, call.Tool = in.SessionID, in.Folder, in.Tool
	if in.ConversationID != "" {
		call.Session = in.ConversationID
	}
	if call.Folder == "" && len(in.Roots) > 0 {
		call.Folder = in.Roots[0]
	}
	if in.AgentID != "" {
		call.Subagent = strings.TrimSpace(in.AgentType + " " + in.AgentID)
	}
	switch in.Event {
	case "PreToolUse", "preToolUse":
		// Codex reads "ask" and then lets the call run. Cursor does not follow it
		// for this event.
		call.CanAsk = h.Enforce && h.Assistant == ClaudeCode
	case "beforeShellExecution":
		call.CanAsk = h.Enforce && h.Assistant == Cursor
		call.Tool, call.Arguments = "Shell", map[string]any{"command": in.Command}
		return call, nil
	case "beforeReadFile":
		call.Tool, call.Arguments = "Read", map[string]any{"file_path": in.FilePath}
		return call, nil
	case "beforeMCPExecution":
		call.CanAsk = h.Enforce && h.Assistant == Cursor
		if in.Server != "" {
			call.Tool = "mcp__" + in.Server + "__" + in.Tool
		}
	case "":
		return call, errors.New("the hook input names no event")
	default:
		if in.quiet() {
			return call, errNotBefore
		}
		return call, errors.New("the hook input names an unknown event with a tool call")
	}
	if call.Tool == "" {
		return call, errors.New("the hook input names no tool")
	}
	input := bytes.TrimSpace(in.Input)
	if len(input) > 0 && input[0] == '"' { // Cursor sends the arguments of an MCP tool as text
		var text string
		if json.Unmarshal(input, &text) != nil {
			return call, errors.New("the hook input is not the expected JSON")
		}
		input = []byte(text)
	}
	if len(input) > 0 && !bytes.Equal(input, []byte("null")) && json.Unmarshal(input, &call.Arguments) != nil {
		call.Arguments = map[string]any{"input": string(input)} // free text, as some tools of Codex take it
	}
	return call, nil
}

// Run reads one hook input and writes the answer. Problems go to problems, and
// never into the answer, where the assistant would misread them.
func (h *Hook) Run(ctx context.Context, in io.Reader, out, problems io.Writer) error {
	data, err := io.ReadAll(io.LimitReader(in, maxHookInput+1))
	if err == nil && len(data) > maxHookInput {
		err = errors.New("the hook input is larger than 16 MB")
	}
	var call aicontainment.AgentCall
	if err == nil {
		call, err = h.parse(data)
	}
	if errors.Is(err, errNotBefore) {
		return h.answer(out, "")
	}
	// An agent writes its own arguments. Input that cannot be read must not be
	// a way around --enforce, so it is no case of an engine that is away.
	unread := err != nil
	var verdict aicontainment.AgentVerdict
	if err == nil {
		verdict, err = h.Client.Ask(ctx, call)
	}
	if err != nil {
		fmt.Fprintln(problems, "1sec agent-hook:", err)
		if verdict.Rule == aicontainment.RulePaused {
			return h.answer(out, verdict.Reason)
		}
		if h.Enforce && (unread || h.RefuseUnreachable || Unjudged(err)) {
			return h.answer(out, "no check was possible: "+err.Error())
		}
		return h.answer(out, "")
	}
	if verdict.Decision == aicontainment.AgentRefuse && (h.Enforce || verdict.Rule == aicontainment.RulePaused) {
		return h.answer(out, verdict.Reason)
	}
	if verdict.Decision == aicontainment.AgentAsk {
		return h.ask(out, "1-SEC: "+verdict.Reason+".")
	}
	return h.answer(out, "")
}

// ask lets the person decide, in the form of the assistant.
func (h *Hook) ask(out io.Writer, reason string) error {
	if h.Assistant == Cursor {
		return json.NewEncoder(out).Encode(map[string]any{"permission": "ask", "user_message": reason, "agent_message": reason})
	}
	return json.NewEncoder(out).Encode(map[string]any{"hookSpecificOutput": map[string]any{
		"hookEventName": "PreToolUse", "permissionDecision": "ask", "permissionDecisionReason": reason,
	}})
}

// Refusal is the text that the agent and the person read.
func Refusal(reason string) string {
	return "Refused by 1-SEC: " + strings.TrimRight(reason, ". ") + ". Do not look for another way to do the same; tell the person."
}

// answer writes the decision in the form of the assistant. Without a reason to
// refuse, Claude Code and Codex get nothing, which leaves the decision to them.
func (h *Hook) answer(out io.Writer, refuse string) error {
	var v any
	switch {
	case h.Assistant == Cursor && refuse == "":
		v = map[string]any{"permission": "allow"}
	case h.Assistant == Cursor:
		v = map[string]any{"permission": "deny", "user_message": Refusal(refuse), "agent_message": Refusal(refuse)}
	case refuse == "":
		return nil
	default:
		v = map[string]any{"hookSpecificOutput": map[string]any{
			"hookEventName": "PreToolUse", "permissionDecision": "deny", "permissionDecisionReason": Refusal(refuse),
		}}
	}
	return json.NewEncoder(out).Encode(v)
}

// Settings returns the lines that start this hook and the files they belong in.
func Settings(assistant, program string, options []string, failClosed bool) (lines string, files []string, err error) {
	var v any
	arguments := append([]string{"agent-hook"}, options...)
	command := quoted(program) + " " + strings.Join(arguments, " ")
	switch assistant {
	case ClaudeCode:
		one := map[string]any{"type": "command", "command": program, "args": arguments, "timeout": 15}
		if failClosed {
			one["onFailure"] = "block"
		}
		v = map[string]any{"hooks": map[string]any{"PreToolUse": []any{map[string]any{"matcher": "*", "hooks": []any{one}}}}}
		files = []string{"~/.claude/settings.json (one person)", "managed-settings.json in the system folder of Claude Code (everybody, needs administrator rights)"}
	case Codex:
		one := map[string]any{"type": "command", "command": command, "timeout": 15}
		v = map[string]any{"hooks": map[string]any{"PreToolUse": []any{map[string]any{"hooks": []any{one}}}}}
		files = []string{"~/.codex/hooks.json (one person; then trust it with /hooks in Codex)", "hooks.json in the system folder of Codex (everybody, needs administrator rights)"}
	case Cursor:
		one := map[string]any{"command": command, "timeout": 15}
		if failClosed {
			one["failClosed"] = true
		}
		v = map[string]any{"version": 1, "hooks": map[string]any{"preToolUse": []any{one}}}
		files = []string{"~/.cursor/hooks.json (one person)", "hooks.json in the system folder of Cursor (everybody, needs administrator rights)"}
	default:
		return "", nil, fmt.Errorf("the agent must be %s, %s or %s", ClaudeCode, Codex, Cursor)
	}
	var b bytes.Buffer
	encoder := json.NewEncoder(&b)
	encoder.SetEscapeHTML(false)
	encoder.SetIndent("", "  ")
	err = encoder.Encode(v)
	return b.String(), files, err
}

func quoted(program string) string {
	if strings.ContainsAny(program, " '()&") {
		return `"` + program + `"`
	}
	return program
}
