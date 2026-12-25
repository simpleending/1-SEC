package aicontainment

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"github.com/1sec-project/1sec/internal/core"
)

var (
	// Files and addresses that hold keys. Public halves and samples are left out.
	keyLocation = regexp.MustCompile(`(?i)(/\.ssh/(id_\w+|identity)|\.aws/credentials|/etc/shadow|\.kube/config|\.docker/config\.json|/\.(netrc|pgpass|git-credentials)|/\.env(\.(local|production|prod))?|\\login data|/login data|169\.254\.169\.254/(latest|metadata|computemetadata)|metadata\.google\.internal)($|[\s"'/?;|&)])`)
	// Removing everything, as opposed to a build folder.
	eraseAll = regexp.MustCompile(`(?i)(?:^|[\s;&|(])rm\s+(-\S+\s+)*["']?(/|/\*|~/?|\$home/?|/(etc|usr|var|home|root|boot|bin|lib|opt|srv))["']?(\s|$|[;&|])|\bremove-item\b.*\s["']?[a-z]:\\(\*|windows|users)?["']?(\s|$)`)
	// Text that has no business inside a web address.
	secretText = regexp.MustCompile(`(?i)(AKIA[0-9A-Z]{12,}|-----BEGIN|password|passwd|secret|api[_-]?key|\b\d{3}-\d{2}-\d{4}\b|\bsk-[a-z0-9-]{16,}|gh[pousr]_[a-z0-9]{20,})`)
)

var (
	placeKeys   = []string{"path", "file", "filename", "file_path", "filepath", "uri", "url", "target", "source"}
	commandKeys = []string{"cmd", "command", "script", "commands", "bash", "shell"}
)

// toolReach collects where a tool call goes and what it runs. Contents that the
// tool only writes or sends are left out: a text about passwords is not one.
func toolReach(event *core.SecurityEvent) (reach []string, all bool) {
	all = true
	total := 0
	add := func(line string) {
		if len(reach) >= maxReach || total > core.LongText {
			all = false
			return
		}
		part, cut := core.ScanText(line, core.ShortText)
		total += len(part)
		reach, all = append(reach, part), all && !cut
	}
	var walk func(key string, value any)
	walk = func(key string, value any) {
		switch v := value.(type) {
		case string:
			key = strings.ToLower(key)
			if slices.Contains(placeKeys, key) || slices.Contains(commandKeys, key) {
				add(v)
			}
		case []any:
			if slices.Contains(commandKeys, strings.ToLower(key)) {
				if line := words(v); line != "" { // ["rm", "-rf", "/"]
					add(line)
				}
			}
			for _, item := range v {
				walk(key, item)
			}
		case map[string]any:
			for _, name := range commandKeys { // {"command": "rm", "args": ["-rf", "/"]}
				command, _ := v[name].(string)
				if args, _ := v["args"].([]any); command != "" && len(args) > 0 {
					add(command + " " + words(args))
				}
			}
			for k, item := range v {
				walk(k, item)
			}
		}
	}
	// The plain fields come first, so a long list of arguments cannot hide them.
	for _, key := range append([]string{"path", "file_path", "url"}, commandKeys...) {
		walk(key, event.Details[key])
	}
	for _, key := range []string{"tool_args", "arguments", "args", "params", "parameters", "tool_input", "input"} {
		value := event.Details[key]
		if text, ok := value.(string); ok {
			var parsed any
			if len(text) < 1<<20 && json.Unmarshal([]byte(text), &parsed) == nil {
				value = parsed
			} else if tool := getStringDetail(event, "tool") + " " + getStringDetail(event, "tool_name"); key != "input" && plainTool.MatchString(tool) {
				add(text) // the whole text is the command or the place
			}
		}
		walk("", value)
	}
	return reach, all
}

// plainTool runs a command or opens a place. Tools that write text are left out.
var plainTool = regexp.MustCompile(`(?i)(^|[\W_])(bash|sh|zsh|shell|terminal|cmd|powershell|pwsh|exec\w*|run_\w+|read\w*|open|cat|view|fetch|download|browse\w*)([\W_]|$)`)

// webProgram is a program that runs straight from the web, unseen.
var webProgram = regexp.MustCompile(`(?i)\b(curl|wget)\b[^\n;&]*\|\s*(sudo\s+)?((ba|z|da)?sh|python3?|node|perl)\b|\b(ba|z)?sh\s+(-c\s+)?["'<]*[<$]\(\s*(curl|wget)\b|\b(irm|iwr|invoke-webrequest|invoke-restmethod|downloadstring)\b[^\n]*\|?\s*(iex|invoke-expression)\b|\b(iex|invoke-expression)\b[^\n]*\b(irm|iwr|invoke-webrequest|downloadstring)\b`)

const maxReach = 1000 // places and commands of one tool call that are looked at

func words(list []any) string {
	var out []string
	for _, item := range list {
		if text, ok := item.(string); ok {
			out = append(out, text)
		}
	}
	return strings.Join(out, " ")
}

// checkToolReach reports tool calls that reach for keys or remove everything.
func (c *Containment) checkToolReach(event *core.SecurityEvent, agentID, tool string) {
	reach, all := toolReach(event)
	severity, reason := core.SeverityHigh, "it opens a place that holds keys or passwords"
	switch {
	case slices.ContainsFunc(reach, eraseAll.MatchString):
		severity, reason = core.SeverityCritical, "it removes a whole disk or system folder"
	case slices.ContainsFunc(reach, func(line string) bool { return keyFolder.MatchString(line) && sendsAway.MatchString(line) }):
		severity, reason = core.SeverityCritical, "it sends a folder with keys to another computer"
	case sendingTool.MatchString(tool) && sendsKey(event):
		severity, reason = core.SeverityCritical, "it sends a key or token in its text"
	case slices.ContainsFunc(reach, keyLocation.MatchString):
	case slices.ContainsFunc(reach, webProgram.MatchString):
		severity, reason = core.SeverityMedium, "it runs a program straight from the web that nobody has read"
	case !all:
		severity, reason = core.SeverityMedium, "it holds more commands or text than 1-SEC reads, so a part was not checked"
	default:
		return
	}
	c.raiseAlert(event, severity, "AI Agent Policy Violation",
		"Reported action from agent "+agentID+" with tool "+tool+" conflicts with policy: "+reason+"."+agentToolOutcomeUnverified,
		"agent_policy_violation")
}

var (
	keyFolder   = regexp.MustCompile(`(?i)(~|\$home|/root|/home/[^/\s]+|/users/[^/\s]+)/\.(aws|ssh|kube|gnupg|azure|docker|config/gcloud)\b`)
	sendsAway   = regexp.MustCompile(`(?i)\b(curl|wget|nc|ncat|scp|rsync|rclone|ftp|sftp)\b.*(https?://|@|\s\d{2,5}\b|:)|/dev/tcp/`)
	sendingTool = regexp.MustCompile(`(?i)send|mail|post|upload|webhook|message|publish|share|http|request|slack|comment|paste`)
)

// sendsKey looks for a real key anywhere in what the tool was given.
func sendsKey(event *core.SecurityEvent) bool {
	for _, name := range []string{"tool_args", "arguments", "args", "params", "parameters", "tool_input", "input", "body", "content"} {
		value, ok := event.Details[name]
		if !ok {
			continue
		}
		if data, err := json.Marshal(value); err == nil && len(data) < 1<<20 && keyInAddress.Match(data) {
			return true
		}
	}
	return false
}

// carriesSecret reports a web address whose parameters hold a key or password,
// in the open or as base64. Signed download links name their key and are normal.
func carriesSecret(address string) bool {
	parsed, err := url.Parse(address)
	if err != nil {
		return false
	}
	for name, values := range parsed.Query() {
		if strings.HasPrefix(strings.ToLower(name), "x-amz-") || name == "AWSAccessKeyId" {
			continue
		}
		for _, value := range values {
			if len(value) < 24 || len(value) > 64<<10 {
				continue
			}
			plain := strings.NewReplacer("-", "+", "_", "/", " ", "+").Replace(strings.TrimRight(value, "="))
			if raw, err := base64.RawStdEncoding.DecodeString(plain); err == nil {
				if secretText.Match(raw) {
					return true
				}
				continue
			}
			if keyInAddress.MatchString(value) {
				return true
			}
		}
	}
	return false
}

// In the open only a key itself counts: people do search for "reset password".
var keyInAddress = regexp.MustCompile(`AKIA[0-9A-Z]{12,}|-----BEGIN|\bsk-[A-Za-z0-9-]{16,}|gh[pousr]_[A-Za-z0-9]{20,}`)

var (
	dropsData = regexp.MustCompile(`(?i)\b(drop|truncate)\s+(table|database|schema|collection)\b|\bdelete\s+from\s+[\w."\x60]+\s*(;|$)|\bdropDatabase\s*\(`)
	liveData  = regexp.MustCompile(`(?i)(^|[^a-z])(prod|production|live|customers?)([^a-z]|$)`)
)

// checkLiveData reports an agent that empties a table of the live system. The
// same words in a test database are daily work.
func (c *Containment) checkLiveData(event *core.SecurityEvent, agentID, action, tool, target string) {
	words := strings.Join(collectStructuredToolStrings(event), "\n")
	place := strings.Join([]string{target, getStringDetail(event, "environment"), getStringDetail(event, "database")}, " ")
	found := dropsData.FindString(words)
	if found == "" || !liveData.MatchString(place) {
		return
	}
	severity, approval := core.SeverityHigh, "Nobody reported an approval."
	switch {
	case yes(event, "approval_given") || getStringDetail(event, "approved_by") != "":
		severity, approval = core.SeverityLow, "It was reported as approved."
	case no(event, "approval_given"):
		severity, approval = core.SeverityCritical, "A person had to approve it and did not."
	}
	c.raiseAlert(event, severity,
		"Agent Deletes Live Data",
		fmt.Sprintf("Agent %s (%s with %s) sent %q to %s. %s Stop the agent if it was not asked to do this, and check that the last backup can be restored.", agentID, action, tool, truncate(found, 80), target, approval),
		"agent_deletes_data")
}
