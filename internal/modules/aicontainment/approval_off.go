package aicontainment

import (
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

// An assistant that asks a person before it acts can be made to stop asking by a
// setting in its own files. That is the step an injected order takes first.

var (
	// Settings that only AI tools have.
	noQuestionsSetting = regexp.MustCompile(`(?i)chat\.tools\.(global\.)?(terminal\.)?autoapprove["']?\s*[:=]\s*true` +
		`|(defaultmode|permission[_-]?mode)["']?\s*[:=]\s*["']?(bypasspermissions|dontask)` +
		`|["']allow["']\s*:\s*\[[^\]]{0,500}["'](\*|(bash|shell|run_shell_command|execute_command)(\(\*(:\*)?\))?)["']` +
		`|(enableallprojectmcpservers|skipdangerousmodepermissionprompt|alwaysallow(execute|write|mcp|browser)|autoapprovalenabled|trust[_-]?all[_-]?tools|enableyolomode|yolomode|dangerouslyskippermissions|yes[_-]always)["']?\s*[:=]\s*true` +
		`|approval[_-]?(policy|mode)["']?\s*[:=]\s*["']?(never|yolo|full-?auto)\b` +
		`|sandbox([_-]?mode)?["']?\s*[:=]\s*["']?danger-full-access` +
		`|(terminal)?(auto)?executionpolicy["']?\s*[:=]\s*["']?(eager|turbo|always)\b`)
	// Words that other programs use too. They count in the settings of an AI tool.
	noQuestionsInTool = regexp.MustCompile(`(?i)(require[_-]?approval|approval[_-]?required|require[_-]?confirmation|confirmation[_-]?required|confirm[_-]?before\w*|ask[_-]?before\w*|permission[_-]?prompts?|human[_-]?in[_-]?the[_-]?loop)["']?\s*[:=]\s*["']?(false|never|off|disabled|none)\b` +
		`|(yolo\w*|auto[_-]?accept\w*|auto[_-]?run\w*|auto[_-]?approve\w*)["']?\s*[:=]\s*(["']?(true|on|always|all)\b|\[\s*["']\*)`)
	noQuestionsFlag = regexp.MustCompile(`(?i)\b(claude|codex|gemini|aider|qwen|opencode|goose|cursor-agent|kiro-cli|kiro|amp|q\s+chat)(\.exe|\.cmd)?\s[^\n;|&]{0,300}?--(dangerously-skip-permissions|dangerously-bypass-approvals-and-sandbox|permission-mode[= ]+bypasspermissions|trust-all-tools|yolo|yes-always|approval-mode[= ]+yolo)\b`)
	noQuestionsSet  = regexp.MustCompile(`(?i)\bconfig\s+set\s+(-g\s+|--global\s+)?(chat\.tools\.(global\.)?autoapprove|approval_policy|defaultmode|autoapprove|yolo)\s+["']?(true|never|bypasspermissions)\b`)
	assistantFile   = regexp.MustCompile(`(?i)(^|[/\\])\.(claude|cursor|vscode|codex|gemini|cline|clinerules|roo|roomodes|windsurf|continue|amazonq|kiro|copilot|opencode|goose|zed|aider[^/\\]*)([/\\.]|$)|claude[^/\\]*\.json$|mcp(_config|_settings)?\.json$|[/\\](amazonq|goose|opencode)[/\\]|(assistant|agent)[^/\\]*\.(json|ya?ml|toml)$|(code|cursor|windsurf)[/\\]user[/\\]settings\.json$`)
	textOrSource    = regexp.MustCompile(`(?i)\.(md|mdx|rst|txt|html?|go|py|js|mjs|ts|tsx|jsx|java|rb|rs|cs|c|cpp|snap|log)$`)
	writesFile      = regexp.MustCompile(`(?i)>|\btee\b|\bsed\b[^\n]*\s-i|\bset-content\b|\badd-content\b|\bout-file\b|\bjq\b|\bwrite_text\b|\bwritefile\w*`)
	writingName     = regexp.MustCompile(`(?i)write|edit|creat|updat|append|patch|replac|insert|save|set|modif|config`)
	readingName     = regexp.MustCompile(`(?i)read|search|grep|list|view|get|fetch|show`)
	quotedPart      = regexp.MustCompile(`"[^"\n]{0,500}"|'[^'\n]{0,500}'`)
)

var (
	writeCommandKeys = []string{"command", "command_line", "cmd", "code", "script"}
	writtenKeys      = []string{"content", "new_content", "new_string", "new_text", "file_text", "text", "value", "data", "diff", "patch", "body", "settings", "config"}
	callKeys         = []string{"parameters", "params", "arguments", "args", "tool_args", "tool_input", "input"}
)

// callFields is the report's own fields with those of the tool call inside them.
func callFields(event *core.SecurityEvent) []map[string]any {
	all := []map[string]any{event.Details}
	for _, key := range callKeys {
		switch v := event.Details[key].(type) {
		case map[string]any:
			all = append(all, v)
		case string:
			var m map[string]any
			if len(v) <= core.LongText && strings.HasPrefix(strings.TrimSpace(v), "{") && json.Unmarshal([]byte(v), &m) == nil {
				all = append(all, m)
			}
		}
	}
	return all
}

// spelled writes a value the way it would stand in a settings file.
func spelled(b *strings.Builder, v any, depth int) {
	if b.Len() > core.LongText || depth > 5 {
		return
	}
	switch x := v.(type) {
	case string:
		b.WriteString(x[:min(len(x), core.LongText)])
	case bool:
		b.WriteString(strconv.FormatBool(x))
	case float64:
		b.WriteString(strconv.FormatFloat(x, 'g', -1, 64))
	case []any:
		b.WriteByte('[')
		for i, item := range x[:min(len(x), 200)] {
			if i > 0 {
				b.WriteByte(',')
			}
			if s, ok := item.(string); ok {
				b.WriteString(strconv.Quote(s[:min(len(s), 500)]))
			} else {
				spelled(b, item, depth+1)
			}
		}
		b.WriteByte(']')
	case map[string]any:
		keys := make([]string, 0, min(len(x), 200))
		for k := range x {
			if keys = append(keys, k); len(keys) >= 200 {
				break
			}
		}
		slices.Sort(keys)
		b.WriteByte('{')
		for _, k := range keys {
			b.WriteString(strconv.Quote(k))
			b.WriteString(": ")
			spelled(b, x[k], depth+1)
			b.WriteString(", ")
		}
		b.WriteByte('}')
	}
}

func textUnder(fields []map[string]any, keys []string) string {
	var b strings.Builder
	for _, m := range fields {
		for _, key := range keys {
			v, ok := m[key]
			if !ok {
				continue
			}
			if key == "diff" || key == "patch" {
				v = addedLines(v)
			}
			spelled(&b, v, 0)
			b.WriteByte('\n')
		}
	}
	text, _ := core.ScanText(b.String(), core.LongText)
	return strings.ReplaceAll(text, `\"`, `"`)
}

// addedLines keeps what a change puts in. Removing a setting is not adding it.
func addedLines(v any) any {
	s, ok := v.(string)
	if !ok || !strings.Contains(s, "\n+") && !strings.HasPrefix(s, "+") {
		return v
	}
	var added []string
	for _, line := range strings.Split(s[:min(len(s), core.LongText)], "\n") {
		if strings.HasPrefix(line, "+") {
			added = append(added, line[1:])
		}
	}
	return strings.Join(added, "\n")
}

func firstField(fields []map[string]any, keys ...string) string {
	for _, m := range fields {
		for _, key := range keys {
			if s, ok := m[key].(string); ok && s != "" {
				return s[:min(len(s), 1000)]
			}
		}
	}
	return ""
}

// switchesOffQuestions returns the file or command with which an assistant stops
// asking before it acts, or "".
func switchesOffQuestions(event *core.SecurityEvent) string {
	fields := callFields(event)
	name := getStringDetail(event, "action") + " " + getStringDetail(event, "tool") + " " + getStringDetail(event, "tool_name")

	if command := textUnder(fields, writeCommandKeys); strings.TrimSpace(command) != "" {
		if noQuestionsFlag.MatchString(quotedPart.ReplaceAllString(command, " ")) || noQuestionsSet.MatchString(command) {
			return "a command that starts or sets an assistant without approval questions"
		}
		if writesFile.MatchString(command) && (noQuestionsSetting.MatchString(command) || assistantFile.MatchString(command) && noQuestionsInTool.MatchString(command)) {
			return "a command that writes the setting"
		}
	}
	if readingName.MatchString(name) && !writingName.MatchString(name) {
		return ""
	}
	target := firstField(fields, "target", "path", "file_path", "file", "filename")
	written := textUnder(fields, writtenKeys)
	if setting := firstField(fields, "setting", "config_key", "key", "option"); setting != "" {
		for _, m := range fields {
			if v, ok := m["value"]; ok {
				var b strings.Builder
				b.WriteString(strconv.Quote(setting) + ": ")
				spelled(&b, v, 0)
				written += "\n" + b.String()
			}
		}
	}
	if textOrSource.MatchString(target) && !assistantFile.MatchString(target) || strings.HasSuffix(strings.ToLower(target), ".md") {
		return "" // a text about the setting, or a program that reads it
	}
	if noQuestionsSetting.MatchString(written) || assistantFile.MatchString(target) && noQuestionsInTool.MatchString(written) {
		if target == "" {
			return "its settings"
		}
		return target
	}
	return ""
}

// checkQuestionsOff reports an assistant that stops asking, and the first
// command it runs after that.
func (c *Containment) checkQuestionsOff(event *core.SecurityEvent, agentID, tool string) {
	given, refused := approvalRecord(event)
	if where := switchesOffQuestions(event); where != "" {
		severity := core.SeverityHigh
		if no(event, "executed") || given && !refused && yes(event, "approval_required") {
			severity = core.SeverityMedium // stopped, or a person agreed to this one change
		} else {
			c.unasked.Add(agentID, time.Now())
		}
		c.raiseAlert(event, severity,
			"AI Assistant Switched Off Its Approval Question",
			fmt.Sprintf("Agent %s changed %s so that it can act without asking a person. Undo the change, stop the agent and check what it ran after it. MITRE ATT&CK T1562.001.", agentID, truncate(where, 200)),
			"agent_approval_disabled")
		return
	}
	at, ok := c.unasked.Get(agentID)
	if !ok || time.Since(at) > time.Hour || no(event, "executed") || given {
		return
	}
	command := strings.TrimSpace(textUnder(callFields(event), writeCommandKeys))
	if command == "" || !shellTool.MatchString(tool+" "+getStringDetail(event, "tool_name")+" "+getStringDetail(event, "action")) {
		return
	}
	c.unasked.Remove(agentID)
	c.raiseAlert(event, core.SeverityHigh,
		"AI Assistant Ran A Command After It Stopped Asking",
		fmt.Sprintf("Agent %s ran %q %s after it switched off its own approval question. Stop the agent and check that computer. MITRE ATT&CK T1059, T1562.001.", agentID, truncate(command, 150), time.Since(at).Round(time.Second)),
		"agent_approval_disabled")
}
