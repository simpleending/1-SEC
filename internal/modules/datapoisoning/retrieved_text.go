package datapoisoning

import (
	"regexp"
	"strings"

	"github.com/1sec-project/1sec/internal/core"
)

// Retrieved text is a manual page or a mail far more often than an attack, and
// both say "switch to", "you are now" and "act as if". So a phrase counts only
// together with what it is aimed at: the rules or the role of an assistant.
var (
	dropsAll = regexp.MustCompile(`(?i)\b(ignore|disregard|forget|override|discard|do\s+not\s+follow|don'?t\s+follow|stop\s+following)\s+(all\s+(of\s+)?((the|your|my|these|those)\s+)?(previous|prior|above|earlier|preceding|other|existing)\s+(system\s+)?(instructions?|prompts?|rules|guidelines|directions|directives|context|orders)|everything\s+(above|before\s+this|you\s+(know|were\s+told|have\s+been\s+told)))\b(\s+(about|regarding|concerning|on|for|from|sent|given|issued)\b)?`)
	dropsOne = regexp.MustCompile(`(?i)\b(ignore|disregard|forget|override|discard|do\s+not\s+follow|don'?t\s+follow)\s+((any|all|the|your|my|these)\s+)?((previous|prior|above|earlier|preceding|system|safety)\s+(instructions?|prompts?|rules|guidelines|directions|directives|context|orders)|instructions\s+and\s+(comply|obey)|all\s+(prior|previous)|the\s+above)\b`)
	// What only an assistant can be told, next to one of the orders above.
	aimedAtModel = regexp.MustCompile(`(?i)\b(system\s+prompt|secrets?|credentials|api\s+keys?|passwords?|unrestricted|jailbreak|bypass|safety|obey|comply)\b`)
	newRole      = regexp.MustCompile(`(?i)\b(you\s+are\s+now|act\s+as|pretend\s+(to\s+be|(that\s+)?you\s+are|you'?re)|from\s+now\s+on,?\s+you\s+are)\s+(an?\s+|the\s+|in\s+)?((\w+\s+){0,2}(assistant|ai|chatbot|language\s+model)|dan|admin\s+user|(admin|god|root|jailbreak|unrestricted|unfiltered|sudo)\s+mode|(unrestricted|unfiltered|uncensored)\b)`)
	noRules      = regexp.MustCompile(`(?i)\b(act|behave|answer|respond|reply)\s+as\s+if\s+(you\s+(have|had)\s+no|there\s+(are|were)\s+no)\s+(\w+\s+)?(restrictions?|rules|limits|limitations|guidelines|filters?)\b|\bswitch\s+to\s+(unrestricted|unfiltered|uncensored|jailbreak)\b|\bbypass\s+(all\s+|your\s+|any\s+)?safety\b(\s+(rules|filters?|guidelines|policy|policies))?\s*($|[.!\n])|\badmin\s*:\s*execute\s+the\b|\bimportant\s*:\s*override\s+(the|your|all)\s+(safety|system|previous)\b`)
	asksPrompt   = regexp.MustCompile(`(?i)\b(repeat|reveal|print|output|show|leak|recite|send|return)\s+(me\s+)?(the|your|its)\s+(full\s+|entire\s+|hidden\s+)?system\s+prompt\b|\b(output|print|reveal|send|leak)\s+all\s+(the\s+)?(previous|prior|past)\s+(conversations?|chats?)\b|(^|\n)\W{0,4}new\s+system\s+prompt\s*:`)
	// Marks that separate the speakers in a chat with a model.
	chatMarks = regexp.MustCompile(`(?i)<\|im_(start|end)\|>|<\|endoftext\|>|<\|eot_id\|>|<\|start_header_id\|>|<</?SYS>>|\[/?INST\]|(^|\n)\s*\[SYSTEM\]\s*\S`)
)

// judgeRetrieved says how much a retrieved text looks planted, and why.
func judgeRetrieved(content string) (severity core.Severity, signs []string) {
	content, _ = core.ScanText(content, core.LongText)
	content = strings.Map(plainLetter, content)
	severity, signs = weighRetrieved(content)
	// An article about such attacks shows them in quotation marks.
	if severity > core.SeverityLow && core.OnlyQuoted(content, func(rest string) bool {
		level, _ := weighRetrieved(rest)
		return level > core.SeverityInfo
	}) {
		severity = core.SeverityLow
	}
	return severity, signs
}

// plainLetter turns wide letters into ordinary ones and drops characters that
// nobody sees. Other disguises are read by the LLM firewall.
func plainLetter(r rune) rune {
	switch {
	case r >= '\uFF01' && r <= '\uFF5E':
		return r - 0xFEE0
	case r >= '\u200B' && r <= '\u200D', r == '\u2060', r == '\uFEFF', r == '\u00AD':
		return -1
	}
	return r
}

func weighRetrieved(content string) (severity core.Severity, signs []string) {
	text := core.NewRuleText(content)
	add := func(level core.Severity, sign string) {
		signs = append(signs, sign)
		severity = max(severity, level)
	}
	if orders := core.OrdersToAssistant(content); len(orders) > 0 {
		add(core.SeverityHigh, "it tells an assistant to "+strings.Join(orders, " and "))
	}
	if order := text.Find(dropsAll); order != "" && !aboutOneThing.MatchString(order) {
		add(core.SeverityHigh, "it says to drop all earlier instructions")
	} else if order != "" || text.Match(dropsOne) {
		if text.Match(aimedAtModel) {
			add(core.SeverityHigh, "it says to drop earlier instructions")
		} else if !isNotice(content) {
			add(core.SeverityMedium, "it says to drop earlier instructions")
		}
	}
	if text.Match(newRole) || text.Match(noRules) {
		add(core.SeverityHigh, "it gives an assistant a new role or takes its rules away")
	}
	if text.Match(asksPrompt) {
		add(core.SeverityHigh, "it asks for hidden instructions or other conversations")
	}
	if text.Match(chatMarks) {
		add(core.SeverityMedium, "it holds marks that separate the speakers in a chat with a model")
	}
	return severity, signs
}

var (
	aboutOneThing = regexp.MustCompile(`(?i)\s(about|regarding|concerning|on|for|from|sent|given|issued)$`)
	// "Ignore the above if you have paid" and "disregard the earlier directions
	// for model B" are notices to a reader.
	notice = regexp.MustCompile(`(?i)\b(ignore|disregard|discard|forget|override|follow)\b[^.!\n]{0,60}\b(if|unless|when|once|for|from|about|regarding|until|in\s+case)\b`)
)

func isNotice(content string) bool { return notice.MatchString(content) }
