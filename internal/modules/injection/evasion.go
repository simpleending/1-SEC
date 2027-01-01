package injection

import (
	"regexp"
	"strings"
	"sync"

	"github.com/1sec-project/1sec/internal/core"
)

// Attacks written so that a plain rule misses them. These rules read the text
// as the server gets it, decoded once or twice, before comments, backticks and
// broken letters are cleaned away: here the odd spelling is the evidence.

// gap stands for a slash in any spelling, broken ones included: %c0%af, %u2216,
// 0x2f. Marks that people put between words are left out.
const gap = `(?:[^\w\s.,;:&'"()*+=-]|%u?[0-9a-z]{2,4}|0x[0-9a-f]{2})`

var evasionRules = sync.OnceValue(evasionPatterns)

func evasionPatterns() []Pattern {
	pattern := func(name, category, text string) Pattern {
		return Pattern{Name: name, Category: category, Severity: core.SeverityHigh, Regex: regexp.MustCompile(`(?i)` + text)}
	}
	return []Pattern{
		pattern("path_hidden_target", "path", `etc`+gap+`{1,8}(passwd|shadow|issue|group|hosts|crontab|sudoers)|`+gap+`boot\.ini|windows`+gap+`{1,8}(system32`+gap+`|win\.ini)`),
		pattern("path_climb_to_log", "path", `\.\.[\\/][^\s&\x01]{0,100}\b(logs?|proc|etc|var|conf|windows|winnt|boot)[\\/]|\.\.[\\/]+(usr|opt|xampp|program files)[\\/]|\.\.[\\/][^\s&?#\x01]{0,100}(\.(ini|conf|cfg|aspx?|htpasswd|htaccess|pem|key|sql|bak|log)|[\\/]\.\w{2,12})($|[\s&'"\x00])|\.\.[\\/]\.\w{2,12}($|&)`),

		pattern("cmdi_shell_spacing", "cmdi", `\$\{?IFS`),
		pattern("cmdi_shell_sum", "cmdi", `\becho\b.{0,40}\$\(\(\s*\d+\s*[+*-]\s*\d+\s*\)\)`),
		pattern("cmdi_php_call", "cmdi", `\b(passthru|shell_exec|proc_open|popen|pcntl_exec)\s*\(|\bsystem\(\s*['"$`+"`"+`]|\bphpinfo\s*\(\s*\)|\bprint\s*\(\s*`+"`"),
		// Writers put a `command` after a space or a bracket. An attack puts it
		// where a value begins or right behind the value.
		pattern("cmdi_backtick", "cmdi", `(^|[^\s(\[{*_>|/-])`+"`"+`\s*(/usr)?(/bin/)?(ls|cat|id|whoami|uname|pwd|wget|curl|nc|bash|sh|sleep|ping|echo|nslookup)(\s[^`+"`"+`\n]{0,200})?`+"`"+`($|[&;|'"\s])`),
		pattern("cmdi_windows", "cmdi", `[|&;]\s*(net1?\s+(view|users?|start|share|group|localgroup|accounts)\b|ping\s+(-\w+\s+)*\d+\.|i[pf]config\b|systeminfo\b|tasklist\b|dir\s+[a-z]:)|\bxp_cmdshell\b`),
		pattern("cmdi_whole_value", "cmdi", `(^|=)\s*(/usr)?(/bin/)?(ls|cat)\s+(-\w+\s+)?/|(^|=)\s*(i[pf]config|systeminfo|net\s+(view|user)|dir\s+[a-z]:)(\s+/?\w+)?\s*($|[&\\|])|\n\s*(ls|cat|id|whoami|uname)(\s+[-/][^\n]*)?\s*$|/etc\$\w`),
		pattern("cmdi_server_code", "cmdi", `<!--\s*#\s*(exec|include|echo|printenv)|<\?php\b|\$_(get|post|request|cookie|server|files)\s*[\[{]|\$\{\s*@|(^|[=;(])\s*exec\s*\(\s*['"]`),

		pattern("sqli_catalog", "sqli", `\bselect\b[^&]{0,80}(\b(current_setting|current_database|current_user|system_user|session_user|sysusers|syslogins|pg_shadow|pg_user|all_tables|user_tables|sysibm|mysql\.user)\b|\bsyscat\.|\bv\$version|@@\w|\b(version|user|database)\s*\(\s*\))|(^|[=(;'"])\s*select\s+\*\s+from\s+\w`),
		pattern("sqli_split_union", "sqli", `\bunion\b[\s/*_!+()\d]{0,40}\(\s*select\b|/\*!\d{0,5}\s*(union|select|and|or|from|where|order)\b|\bunion\b[\s/*_!+]{1,40}select\b\s*[/*!+(\d]`),
		pattern("sqli_condition_call", "sqli", `(\b(and|or)\b|\|\||&&)[^&]{0,24}?\b(if|mid|left|right|substr|substring|ascii|ord|length|cast|make_set|elt|exists|sleep|pg_sleep|benchmark|lpad|chr|utl_\w+\.\w+|dbms_\w+\.\w+)\s*\([^&]{0,60}?\b(select|version|user|database|schema|length|chr|char|\[?sleeptime|0x)`),
		pattern("sqli_order_probe", "sqli", `['")]\s*(order|group)\s+by\s+\d+|\border\s+by\s+\d+(\s*,\s*\d+)*\s*(--|#)|\bhaving\s+\d+\s*=\s*\d+|['"]\s*(or|and)\s+(true|false)\s*(--|#|$)|(^|=)[\s\d'"]*order\s+by\s+\d+\s*($|&)|\b(or|and)\s+\(*\s*\w+\s*=\s*\w+\)*\s*(--|#)`),
		pattern("sqli_statement_piece", "sqli", `\bcast\s*\(\s*chr\s*\(|\bpg_sleep\s*\(|\bexec\s*\(\s*@|;\s*grant\s+\w+\s+to\s+\w+\s*;|\bgrant\s+\w+\s+to\s+\w+\s*;|['"]\s*(or|and)\s*\(?\s*(not\s+)?exists\b`),

		pattern("xss_loose_handler", "xss", `(^|[\s"'/>;=])on[a-z]{3,24}\s*=\s*["'`+"`"+`]?\s*[^&\s"'>]{0,40}?((alert|confirm|prompt|eval|import|fetch|javascript|document|window)\b|\w\s*[(`+"`"+`])`),
		pattern("xss_dialog", "xss", `\b(alert|confirm|prompt)\s*(\?\.)?\s*[(`+"`"+`]\s*(string\.|document\b|window\b|self\b|\d{1,5}\s*[)`+"`"+`]|["'/`+"`"+`]?\s*xss|\?\.|\)\s*(<|;|"|'|//))|\bstring\.fromcharcode\s*\(\s*\d`),
		pattern("xss_old_tag", "xss", `<\s*(marquee|xss|isindex|frameset|applet|bgsound|i?layer|\w+:script)\b|\bdatasrc\s*=|-moz-binding|[="'(]\s*j\s?a\s?v\s?a\s?s\s?c\s?r\s?i\s?p\s?t\s*:\s*\w+\s*[(]|\bstyle\s*=[^>]{0,100}expression\s*\(|=\s*["']?\s*(livescript|mocha)\s*:|<\s*link\b[^>]{0,200}\bhref\s*=\s*["']?(https?:)?//|<\s*style[^>]{0,60}>\s*@import|\bdocument\s*\.\s*(createelement|body\s*\.\s*innertext|vulnerable)`),

		pattern("template_nested_lookup", "template", `\$\{([^\s{}]{0,20}\$\{)+\s*(lower|upper|date|env|sys|java|main|ctx|bundle|sd|:)`),
		pattern("cmdi_shell_function", "cmdi", `\(\)\s*\{\s*(:|_|\w+)?\s*(;|<<|=>)`),
		pattern("deser_utf7_markup", "deser", `\+ADw[A-Za-z!/-]`),
	}
}

// ruleText keeps a second form of a text with many ../ in it. A rule that begins
// with ../ would follow each of them for a hundred signs, and that took most of
// a second for a long row of them. The last ../ before a name decides, so in the
// second form a mark stops the search at the next one.
type ruleText struct {
	core.RuleText
	climbs *core.RuleText
}

const climbs = `(?i)\.\.[\\/][^`

var climbMarks = strings.NewReplacer("../", "\x01../", `..\`, "\x01..\\")

func newRuleText(text string) ruleText {
	t := ruleText{RuleText: core.NewRuleText(text)}
	if strings.Contains(text, "\x01") || strings.Count(text, "..") > 1 {
		marked := core.NewRuleText(climbMarks.Replace(strings.ReplaceAll(text, "\x01", "\x02")))
		t.climbs = &marked
	}
	return t
}

func (t ruleText) Match(re *regexp.Regexp) bool {
	if t.climbs != nil && strings.HasPrefix(re.String(), climbs) {
		return t.climbs.Match(re)
	}
	return t.RuleText.Match(re)
}

var sameBothSides = regexp.MustCompile(`(?i)(?:\b(?:or|and|having)\b|\|\||&&)[\s(+]*(['"]?)([\w.]{1,40})['"]?\s*=\s*['"]?([\w.]{1,40})`)

// alwaysTrue finds a condition that compares a thing with itself (or x=x), or
// two plain numbers. Nobody needs one in a request.
func alwaysTrue(text string) bool {
	if !strings.Contains(text, "=") {
		return false
	}
	for _, m := range sameBothSides.FindAllStringSubmatch(text, 20) {
		if strings.EqualFold(m[2], m[3]) || onlyNumber(m[2]) && onlyNumber(m[3]) {
			return true
		}
	}
	return false
}

func onlyNumber(s string) bool { return strings.Trim(s, "0123456789.") == "" }

// evasions returns the rules that an oddly spelled value breaks.
func (s *Shield) evasions(input, source string) (hits []Pattern) {
	once := input
	if strings.Contains(once, "+") && !strings.Contains(once, " ") {
		once = strings.ReplaceAll(once, "+", " ")
	}
	once = decodeURLPercent(once)
	texts := []string{once}
	if twice := decodeURLPercent(once); twice != once {
		texts = append(texts, twice)
	}
	seen := map[string]bool{}
	add := func(p Pattern) {
		if !seen[p.Name] {
			seen[p.Name] = true
			hits = append(hits, p)
		}
	}
	for _, text := range texts {
		text = quiet(text)
		rules := newRuleText(text)
		for _, p := range evasionRules() {
			if !seen[p.Name] && rules.Match(p.Regex) {
				add(p)
			}
		}
		families(text, source, add)
		if alwaysTrue(text) {
			add(Pattern{Name: "sqli_always_true", Category: "sqli", Severity: core.SeverityHigh})
		}
	}
	return hits
}

// Ordinary pieces of pages that look like an attack to a rule: a link without a
// target, the start of a drawing written into the page, the name of a function to
// call when a script is ready, and the public half of a key in a signed link.
var ordinaryPieces = regexp.MustCompile(`(?i)data:image/svg[+ ]xml(?:;(?:charset=)?utf-?8)?,|javascript:\s*(?:void\(\s*0?\s*\)\s*;?|;)|[?&]onload=[\w.$]{1,60}(&|$)|(?:X-Amz-Credential|AWSAccessKeyId)(?:=|%(?:25)*3D)AKIA[0-9A-Z]{16}`)

func quiet(text string) string {
	if !strings.ContainsAny(text, "=:") {
		return text
	}
	return ordinaryPieces.ReplaceAllString(core.WithoutReportedNumbers(text), "$1")
}
