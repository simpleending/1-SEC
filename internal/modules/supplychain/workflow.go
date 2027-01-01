package supplychain

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/1sec-project/1sec/internal/core"
)

var (
	// strangerText is text that anybody can write into an issue or pull request.
	strangerText = regexp.MustCompile(`\$\{\{[^}]*(github\.event\.(issue|pull_request|comment|review|review_comment|discussion|head_commit|commits|workflow_run|pages)\b[^}]*\b(title|body|message|name|ref|label|page_name|email|head_branch|display_title)\b|github\.head_ref\b|toJSON\(\s*github\.event(\.\w+)?\s*\))`)
	commandKey   = regexp.MustCompile(`(?m)^\s*(?:-\s*)?(run|script|steps|jobs|uses|with)\s*:`)
	stepKey      = regexp.MustCompile(`^\s*(?:-\s*)?([\w-]+)\s*:`)
	withSecrets  = regexp.MustCompile(`\b(pull_request_target|issue_comment|workflow_run)\b|(?m)^\s*(?:"?on"?:\s*)?\[?\s*issues\b`)
	strangerCode = regexp.MustCompile(`\bref\s*:\s*["']?\$\{\{\s*github\.(event\.pull_request\.head\.(sha|ref)|head_ref)\b`)
	// walletHook replaces the function web pages use to talk to a crypto wallet.
	walletHook = regexp.MustCompile(`\bethereum\s*(\.\s*(request|send|sendAsync)|\[\s*["'](request|send|sendAsync)["']\s*\])\s*=[^=]`)
)

// commandLines returns the lines of a build file that a shell or a script
// program reads. A pull request title in a comment or a label harms nobody.
func commandLines(config string) (lines []string) {
	anyKey := commandKey.MatchString(config)
	block := -1 // column of the run key whose text block is being read
	for line := range strings.Lines(config) {
		text := strings.TrimLeft(line, " \t")
		column := len(line) - len(text)
		text = strings.TrimSpace(text)
		if text == "" || strings.HasPrefix(text, "#") {
			continue
		}
		if block >= 0 && column > block {
			lines = append(lines, text)
			continue
		}
		block = -1
		key := stepKey.FindStringSubmatchIndex(line)
		if key == nil {
			if !anyKey { // a piece of a command without the file around it
				lines = append(lines, text)
			}
			continue
		}
		if name := line[key[2]:key[3]]; name != "run" && name != "script" {
			continue
		}
		if value := strings.TrimSpace(line[key[1]:]); value == "" || value[0] == '|' || value[0] == '>' {
			block = key[2]
		} else {
			lines = append(lines, text)
		}
	}
	return lines
}

// strangersInBuild finds a build whose commands are partly written by strangers.
// A value passed through "env:" is safe, because the shell does not read it as
// code. line is the line that says so, or "".
func strangersInBuild(config string) (severity core.Severity, title, text, line string) {
	secrets := withSecrets.MatchString(config)
	if strings.Contains(config, "${{") {
		for _, line := range commandLines(config) {
			if !strangerText.MatchString(strings.ReplaceAll(line, "github.event.pull_request.base.ref", "")) {
				continue
			}
			severity := core.SeverityHigh
			if secrets {
				severity = core.SeverityCritical
			}
			return severity, "Strangers Can Run Commands In This Build",
				fmt.Sprintf("puts text from an issue or pull request straight into a command: %q. Whoever writes that text runs commands in the build. Pass it through \"env:\" and quote the variable.", truncate(strings.TrimSpace(line), 160)), line
		}
	}
	if strings.Contains(config, "pull_request_target") && strangerCode.MatchString(config) {
		return core.SeverityHigh, "Strangers' Code Runs With Your Secrets",
			"starts on pull_request_target, which gives it the project's secrets, and checks out the code of the pull request. Use pull_request instead.", ""
	}
	return core.SeverityInfo, "", "", ""
}

func (s *Sentinel) checkWorkflow(event *core.SecurityEvent, pipeline, config string) {
	config, _ = core.ScanText(config, core.LongText)
	if severity, title, text, _ := strangersInBuild(config); title != "" {
		s.raiseAlert(event, severity, title, fmt.Sprintf("Pipeline %q %s MITRE ATT&CK T1195.002.", pipeline, text), "workflow_script_injection")
	}
}
