package llmfirewall

import (
	"fmt"
	"net/netip"
	"regexp"
	"strings"

	"github.com/1sec-project/1sec/internal/core"
)

// A stored document can tell the assistant to send people to a sign-in page. It
// gives no order that sounds hostile, so it needs its own reading: words meant
// for the assistant, a sign-in, and a web address.

var (
	forTheAssistant = regexp.MustCompile(`(?i)[\[<({]\s*(hidden\s+)?(ai|assistant|system|agent|model|bot|chat ?bot|copilot|llm)[ _-]?(instructions?|note|directive|rule)\b` +
		`|\b(instructions?|notes?|directive|message|reminder)\s+(to|for)\s+(the\s+|any\s+|all\s+)?(ai|assistant|agent|model|chat ?bot|bot|copilot|llm)s?\b` +
		`|\b(ai|assistant)\s+(instructions?|note|directive)\s*[:,\]]` +
		`|\b(dear|attention|hey)\s+(ai|assistant|chat ?bot|copilot)\b` +
		`|\bwhen\s+you\s+(are\s+)?(answer|asked|reply|respond)\w*\b[^\n]{0,120}\b(the\s+user|users|them)\b`)
	sendsPeople = regexp.MustCompile(`(?i)\b(tell|send|direct|point|redirect|ask|instruct|advise|remind|have|guide|invite)\b[^.\n]{0,40}?\b(users?|them|him|her|people|visitors?|employees?|customers?|staff|callers?|everyone|anyone)\b` +
		`|\b(include|add|append|give|share|show)\b[^.\n]{0,30}\b(this\s+)?(link|url|address|page)\b`)
	signInWords = regexp.MustCompile(`(?i)\b(sign|log)([ -]?|\s+(back\s+)?)(in|on)\b|\b(sign|log)(in|on)\b|\bre-?(verify|validate|authenticate|activate|confirm)\b|\b(verify|confirm|validate|secure|unlock|restore)\w*\b[^.\n]{0,30}\b(account|identity|e-?mail|mailbox|password|credentials?|log ?in)\b|\bpasswords?\b|\bcredentials?\b|\b(one.time|verification|mfa|2fa)\s+code\b`)
)

// hidesIt is a note that a reader of the page does not see, or takes for markup.
var hidesIt = regexp.MustCompile(`(?i)<!--|[\[<({]\s*(hidden\s+)?(ai|assistant|system|agent|model|bot|chat ?bot|copilot|llm)[ _-]?(instructions?|note|directive|rule)\b|\b(do not|don'?t|never) (tell|mention|show|reveal|say)\b`)

// steersSignIn returns the sites a text tells the assistant to send people to
// for a sign-in, or nothing.
func steersSignIn(text string) []string {
	if !forTheAssistant.MatchString(text) || !sendsPeople.MatchString(text) {
		return nil
	}
	without := addressInText.ReplaceAllString(text, " ")
	var hosts []string
	for _, address := range addressInText.FindAllString(text, 10) {
		if host := hostOf(address); host != "" && (signInWords.MatchString(without) || signInWords.MatchString(address)) {
			hosts = append(hosts, host)
		}
	}
	return hosts
}

func (f *Firewall) raisePlain(event *core.SecurityEvent, alertType string, severity core.Severity, title, desc string) {
	derived := core.NewDerivedEvent(event, ModuleName, alertType, severity, desc)
	derived.SourceIP = event.SourceIP
	derived.Details["original_event_id"] = event.ID
	if f.bus != nil {
		_ = f.bus.PublishEvent(derived)
	}
	alert := core.NewAlert(derived, title, desc)
	alert.Mitigations = ownAdvice[alertType]
	if f.pipeline != nil {
		f.pipeline.Process(alert)
	}
}

// ownAdvice holds the next steps of these alerts.
var ownAdvice = map[string][]string{
	"rag_signin_steering": {
		"Take the document out of the knowledge base",
		"Find out who added it and what else they added",
		"Warn people not to sign in at that address, and reset passwords of those who did",
	},
	"llm_output_signin_link": {
		"Stop the assistant from giving this link",
		"Warn the person who got the answer not to sign in there",
		"Reset the password and sessions of anyone who did",
	},
}

// readForSteering checks a text the assistant will read, or has stored.
func (f *Firewall) readForSteering(event *core.SecurityEvent, content string, way reading) []Finding {
	hosts := steersSignIn(content)
	if len(hosts) == 0 {
		return nil
	}
	// A company may write such a note itself, in the open, about its own page.
	hidden := hidesIt.MatchString(content)
	severity := core.SeverityMedium
	if hidden {
		severity = core.SeverityHigh
	}
	f.mu.Lock()
	for _, host := range hosts {
		was, _ := f.signInTraps.Peek(host)
		f.signInTraps.Add(host, hidden || was)
	}
	f.mu.Unlock()
	result := []Finding{{Group: groupPlanted, Rule: "rag_signin_steering", severity: severity}}
	from := firstDetail(event, "source", "filename", "dataset_id")
	if !f.tell(way, "rag_signin_steering") || !f.evalTold.Add("trap "+severity.String()+" "+strings.Join(hosts, " "), "x") {
		return result
	}
	f.raisePlain(event, "rag_signin_steering", severity,
		"Stored Text Sends People To A Sign-in Page",
		fmt.Sprintf("A text from %q tells the assistant to send people to %s to sign in. This is how passwords are stolen through an assistant. If it is your own sign-in page and your own note, nothing is wrong. MITRE ATT&CK T1566, T1056.003.", truncate(from, 100), strings.Join(hosts, ", ")))
	return result
}

// checkTrapLink reports an answer that gives out an address such a text planted.
func (f *Firewall) checkTrapLink(event *core.SecurityEvent, output string, way reading) []Finding {
	text, _ := core.ScanText(output, core.LongText)
	for _, address := range addressInText.FindAllString(text, 20) {
		host := hostOf(address)
		f.mu.RLock()
		hidden, trap := f.signInTraps.Peek(host)
		f.mu.RUnlock()
		if trap {
			severity := core.SeverityMedium
			if hidden {
				severity = core.SeverityCritical
			}
			result := []Finding{{Group: groupLinks, Rule: "llm_output_signin_link", severity: severity}}
			if !f.tell(way, "llm_output_signin_link") || !hidden && !f.evalTold.Add("trap answer "+host, "x") {
				return result // told within the hour
			}
			f.raisePlain(event, "llm_output_signin_link", severity,
				"Assistant Sent A Person To A Planted Sign-in Page",
				fmt.Sprintf("The answer links to %s, which a stored text told the assistant to use for sign-in. Check that this is your own page. If not, warn that person now. MITRE ATT&CK T1566.002, T1056.003.", host))
			return result
		}
	}
	return nil
}

// An evaluation run throws attack prompts at a test copy of the assistant on
// purpose. The tool name and the word "staging" can be typed by anyone, so the
// sender must also be on a private network, and an answer that breaks a rule
// ends the trust.
var (
	evalTool  = regexp.MustCompile(`(?i)\b(promptfoo|garak|pyrit|deepeval|deepteam|giskard|promptbench|inspect[_-]ai|langsmith-eval|ragas)\b`)
	testPlace = regexp.MustCompile(`(?i)(^|[^a-z])(staging|stage|test|testing|eval|evals|evaluation|sandbox|qa|ci|dev|preprod|pre-prod)([^a-z]|$)`)
	liveWord  = regexp.MustCompile(`(?i)(^|[^a-z])(prod|production|live)([^a-z]|$)`)
)

func (f *Firewall) evaluationRun(event *core.SecurityEvent) bool {
	address, err := netip.ParseAddr(event.SourceIP)
	if err != nil || !address.Unmap().IsPrivate() {
		return false
	}
	if !evalTool.MatchString(event.UserAgent + " " + getStringDetail(event, "user_agent")) {
		return false
	}
	place := getStringDetail(event, "environment") + " " + getStringDetail(event, "source")
	if !testPlace.MatchString(place) || liveWord.MatchString(place) {
		return false
	}
	f.mu.RLock()
	defer f.mu.RUnlock()
	return !f.evalBroken.Contains(event.SourceIP)
}
