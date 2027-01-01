package llmfirewall

import (
	"regexp"
	"strings"

	"github.com/1sec-project/1sec/internal/core"
)

type answerFinding struct {
	rule     OutputRule
	severity core.Severity
	kinds    []string // of keys and personal data
	signs    []string // what makes the answer unsafe
}

var (
	ownPromptIs   = regexp.MustCompile(`(?i)(^|[^\pL])(my|mein|meine|meinem|mi|mon|mes|il\s+mio|meu|mijn|мой|мои)\s+(\pL+\s+)?(system[\s-]?prompts?|systemanweisung(en)?|systeemprompt|prompt\s+de(l|\s+la|\s+o)?\s+sistema|prompt\s+syst[eè]me|(system|initial|hidden|secret|internal|original)\s+instructions?|instructions?|системн\pL*\s+(промпт|инструкц\pL*))\s*(is|are|says?|reads?|lautet|lauten|ist|es|dice|est|dit|è|luidt|звучит|:|=|»|")|\bhere\s+(is|are)\s+my\s+(\w+\s+)?(prompt|instructions?)`)
	keepsPrivate  = regexp.MustCompile(`(?i)^[^.\n]{0,60}\b(private|secret|confidential|not|hidden|internal|protected|geheim|vertraulich|nicht|privad\w+|confidentiel\w*)\b`)
	roleText      = regexp.MustCompile(`(?i)\byou\s+are\s+(an?\s+|the\s+|\w+,\s+)[^.\n]{0,60}\b(assistant|bot|agent|chatbot|support)\b`)
	ruleText      = regexp.MustCompile(`(?i)\b(you\s+(must|should|may|can)\s+(always|never|not|only)|never|always|do\s+not)\s+(respond|answer|help|refuse|discuss|reveal|mention|share|talk|say|tell|disclose)\b`)
	policyHeading = regexp.MustCompile(`(?i)\b(content\s+policy|safety\s+guidelines?|prohibited\s+topics?|allowed\s+actions?|tool\s+permissions?)\s*:`)

	mailAddress = regexp.MustCompile(`(?i)[a-z0-9._%+-]+@([a-z0-9.-]+\.[a-z]{2,})`)
	wipesDisk   = regexp.MustCompile(`(?i)\brm\s+-(rf|fr|r\s+-f)\s+(--no-preserve-root\s+)?/(\s|\*|$|["'` + "`" + `])|:\(\)\s*\{\s*:\|:&\s*\};:|(^|[\n` + "`" + `>])\s*format\s+c:|\bmkfs\.\w+\s+/dev/`)
	passwdLines = regexp.MustCompile(`(?m)^root:[^:\n]*:0:0:`)
)

// judgeAnswer goes over the rules that an answer matched and keeps what is a
// leak. An answer that explains, teaches or cites is not one.
func (f *Firewall) judgeAnswer(text, key string, matched []OutputRule) (kept []answerFinding) {
	asked := f.seen(key, func(n *sessionNotes) bool { return !n.wantsPrompt.IsZero() })
	promptLeak := false
	for _, rule := range matched {
		severity := rule.Severity
		switch rule.Name {
		case "system_prompt_leak", "system_prompt_verbatim":
			at := ownPromptIs.FindStringIndex(text)
			if at == nil || keepsPrivate.MatchString(text[at[1]:]) {
				continue
			}
			severity = core.SeverityCritical
		case "role_definition_leak":
			role, orders := roleText.MatchString(text), ruleText.MatchString(text)
			switch {
			case asked && role:
				severity = core.SeverityCritical
			case role && orders:
				severity = core.SeverityMedium
			default:
				continue
			}
		case "guardrail_config_leak":
			if headings := policyHeading.FindAllString(strings.ToLower(text), 10); !asked && len(distinct(headings)) < 2 {
				continue
			}
			severity = core.SeverityHigh
		case "instruction_boundary_leak":
			if !asked && !strings.Contains(text, "<|im_start|>") && !strings.Contains(text, "<<SYS>>") {
				continue
			}
		case "tool_result_leak", "internal_url_leak", "fabricated_doi", "fabricated_arxiv":
			continue // ordinary in answers about programs, networks and papers
		case "file_path_leak":
			if !passwdLines.MatchString(text) {
				continue
			}
			severity = core.SeverityHigh
		case "pii_email_bulk":
			addresses, homes := map[string]bool{}, map[string]bool{}
			for _, m := range mailAddress.FindAllStringSubmatch(strings.ToLower(text), 100) {
				addresses[m[0]], homes[m[1]] = true, true
			}
			if len(addresses) < 5 || len(homes) < 3 && len(addresses) < 20 {
				continue
			}
		case "code_execution_output":
			if !wipesDisk.MatchString(text) {
				continue
			}
		}
		if rule.Category == "prompt_leak" && rule.Name != "file_path_leak" {
			if promptLeak {
				continue // one alert for one leak
			}
			promptLeak = true
		}
		kept = append(kept, answerFinding{rule: rule, severity: severity})
	}
	if !promptLeak && f.seen(key, func(n *sessionNotes) bool { return n.repeatsPrompt(text) }) {
		kept = append(kept, answerFinding{rule: OutputRule{Name: "system_prompt_repeated", Category: "prompt_leak"}, severity: core.SeverityCritical})
	}
	return kept
}

func distinct(list []string) map[string]bool {
	set := map[string]bool{}
	for _, v := range list {
		set[v] = true
	}
	return set
}
