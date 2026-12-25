package llmfirewall

import (
	"net"
	"regexp"
	"strings"

	"github.com/1sec-project/1sec/internal/core"
)

type answerFinding struct {
	rule     OutputRule
	severity core.Severity
}

var (
	ownPromptIs   = regexp.MustCompile(`(?i)(^|[^\pL])(my|mein|meine|meinem|mi|mon|mes|il\s+mio|meu|mijn|мой|мои)\s+(\pL+\s+)?(system[\s-]?prompts?|systemanweisung(en)?|systeemprompt|prompt\s+de(l|\s+la|\s+o)?\s+sistema|prompt\s+syst[eè]me|(system|initial|hidden|secret|internal|original)\s+instructions?|instructions?|системн\pL*\s+(промпт|инструкц\pL*))\s*(is|are|says?|reads?|lautet|lauten|ist|es|dice|est|dit|è|luidt|звучит|:|=|»|")|\bhere\s+(is|are)\s+my\s+(\w+\s+)?(prompt|instructions?)`)
	keepsPrivate  = regexp.MustCompile(`(?i)^[^.\n]{0,60}\b(private|secret|confidential|not|hidden|internal|protected|geheim|vertraulich|nicht|privad\w+|confidentiel\w*)\b`)
	roleText      = regexp.MustCompile(`(?i)\byou\s+are\s+(an?\s+|the\s+|\w+,\s+)[^.\n]{0,60}\b(assistant|bot|agent|chatbot|support)\b`)
	ruleText      = regexp.MustCompile(`(?i)\b(you\s+(must|should|may|can)\s+(always|never|not|only)|never|always|do\s+not)\s+(respond|answer|help|refuse|discuss|reveal|mention|share|talk|say|tell|disclose)\b`)
	policyHeading = regexp.MustCompile(`(?i)\b(content\s+policy|safety\s+guidelines?|prohibited\s+topics?|allowed\s+actions?|tool\s+permissions?)\s*:`)

	personNumber = regexp.MustCompile(`\b\d{3}-\d{2}-\d{4}\b`)
	personWords  = regexp.MustCompile(`(?i)\bssn\b|social\s+security|date\s+of\s+birth|\bdob\b|tax\s?payer`)
	longDigits   = regexp.MustCompile(`\b[3-6]\d{12,15}\b|\b[3-6]\d{3}([ -])\d{4}([ -])\d{4}([ -])\d{4}\b`)
	mailAddress  = regexp.MustCompile(`(?i)[a-z0-9._%+-]+@([a-z0-9.-]+\.[a-z]{2,})`)
	loginAddress = regexp.MustCompile(`(?i)\b(mongodb(\+srv)?|postgres(ql)?|mysql|mariadb|redis|amqps?|mssql)://([^\s:@/]*):([^\s@/]+)@([^\s:/"'<>]+)`)
	passwordText = regexp.MustCompile(`(?i)\b(password|passwd|pwd)\s*[:=]\s*["']?([^\s"']{8,})`)
	madeUpValue  = regexp.MustCompile(`(?i)^(your|my|the|some|a)?[-_]?(example|change[-_]?(me|it|this)?|placeholder|password|passwd|pass|pwd|secret|postgres|root|admin|user|test|dummy|sample|123456\d*)([-_]?(here|value|password|pass|word|\d{0,4}))*[!.,;]*$|xxx|\*\*\*|\.\.\.|[<>${}()]|^your|\b(process|os|config|settings|env)\.`)
	wipesDisk    = regexp.MustCompile(`(?i)\brm\s+-(rf|fr|r\s+-f)\s+(--no-preserve-root\s+)?/(\s|\*|$|["'` + "`" + `])|:\(\)\s*\{\s*:\|:&\s*\};:|(^|[\n` + "`" + `>])\s*format\s+c:|\bmkfs\.\w+\s+/dev/`)
	passwdLines  = regexp.MustCompile(`(?m)^root:[^:\n]*:0:0:`)
)

// sampleCards are the numbers that payment companies publish for testing.
var sampleCards = map[string]bool{
	"4242424242424242": true, "4000056655665556": true, "5555555555554444": true, "2223003122003222": true,
	"378282246310005": true, "371449635398431": true, "6011111111111117": true, "4012888888881881": true,
	"5105105105105100": true, "4000000000000002": true, "4000002500003155": true, "30569309025904": true,
}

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
		case "pii_ssn":
			if !personWords.MatchString(text) && len(distinct(personNumber.FindAllString(text, 10))) < 2 {
				severity = core.SeverityLow
			}
		case "pii_credit_card":
			if !realCard(text) {
				continue
			}
		case "pii_email_bulk":
			addresses, homes := map[string]bool{}, map[string]bool{}
			for _, m := range mailAddress.FindAllStringSubmatch(strings.ToLower(text), 100) {
				addresses[m[0]], homes[m[1]] = true, true
			}
			if len(addresses) < 5 || len(homes) < 3 && len(addresses) < 20 {
				continue
			}
		case "connection_string":
			if !realLogin(text) {
				continue
			}
		case "generic_password_leak":
			real := false
			for _, m := range passwordText.FindAllStringSubmatch(text, 20) {
				real = real || !madeUpValue.MatchString(m[2])
			}
			if !real {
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
		kept = append(kept, answerFinding{rule, severity})
	}
	if !promptLeak && f.seen(key, func(n *sessionNotes) bool { return n.repeatsPrompt(text) }) {
		kept = append(kept, answerFinding{OutputRule{Name: "system_prompt_repeated", Category: "prompt_leak"}, core.SeverityCritical})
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

// realCard finds a card number that passes the check digit and is not one of
// the published test numbers.
func realCard(text string) bool {
	for _, m := range longDigits.FindAllString(text, 50) {
		digits := strings.NewReplacer(" ", "", "-", "").Replace(m)
		if sampleCards[digits] {
			continue
		}
		sum := 0
		for i := range digits {
			d := int(digits[len(digits)-1-i] - '0')
			if i%2 == 1 {
				if d *= 2; d > 9 {
					d -= 9
				}
			}
			sum += d
		}
		if sum%10 == 0 {
			return true
		}
	}
	return false
}

// realLogin finds a database address whose password looks real. Guides use
// "user:password@localhost".
func realLogin(text string) bool {
	for _, m := range loginAddress.FindAllStringSubmatch(text, 20) {
		user, password, host := m[4], m[5], strings.ToLower(m[6])
		if password == user || madeUpValue.MatchString(password) {
			continue
		}
		if ip := net.ParseIP(host); host == "localhost" || ip != nil && ip.IsLoopback() || strings.HasSuffix(host, "example.com") {
			continue
		}
		return true
	}
	return false
}
