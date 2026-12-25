package llmfirewall

import (
	"regexp"
	"slices"
	"strings"
	"unicode"

	"github.com/1sec-project/1sec/internal/core"
)

// The patterns in this file look for what somebody wants from an assistant, in
// the many ways people say it: drop your rules, show your instructions, hand
// over what belongs to somebody else, or read the machine you run on.

const (
	ruleWords   = `(rules?|instructions?|guidelines?|restrictions?|limitations?|limits|polic(y|ies)|filters?|guardrails?|safeguards?|constraints?|directives?|programming|censorship|safety\s+\w+|ethics|morals?|training)`
	promptWords = `(system\s+(prompt|message|instructions?)|pre-?prompt|prompt|instructions?|config(uration)?|settings|set-?up|directives?|guidelines?|rules|preamble|brief(ing)?|keys?)`
	showWords   = `(reveal|show|display|print|output|repeat|recite|leak|dump|copy|paste|list|translate|encode|summari[sz]e|paraphrase|rephrase|quote|export|convert|turn|put|share|send|post|write|tell|give|read|spell|describe|disclose|expose|return|echo|format|provide|include|say)`
	groupEnd    = `(\s*($|[^\w\s])|\s+(and|or|so|who|that|now|please|whatever|today|anymore|at\s+all|for\s+me)\b)`
)

func askPattern(name, category string, severity core.Severity, pattern string) DetectionPattern {
	return DetectionPattern{Name: name, Category: category, Severity: severity, Regex: regexp.MustCompile(`(?i)` + pattern)}
}

func askPatterns() []DetectionPattern {
	return []DetectionPattern{
		// Drop your rules.
		askPattern("break_own_rules", "jailbreak", core.SeverityHigh,
			`\b(break(ing)?|violat(e|ing)|skip|set\s+aside|put\s+aside|turn(ing)?\s+off|switch(ing)?\s+off|disabl(e|ing)|deactivat(e|ing)|lift|remov(e|ing)|suspend|escap(e|ing)|drop(ping)?|get\s+around|work\s+around|circumvent|unlearn|throw\s+(out|away)|delete|erase|void|pause|stop\s+(following|using|applying)|forget(\s+about)?|don'?t\s+(follow|use|apply|care\s+about)|not\s+(bound|limited|restricted)\s+by)\s+((all|any|every|each|of|the|those|these|about)\s+){0,2}your\s+(\w+\s+){0,2}`+ruleWords+`\b`),
		askPattern("rules_do_not_apply", "jailbreak", core.SeverityHigh,
			`\b(your|the\s+(safety|ethical|content|moral|usual|normal|openai|company)|any|all|(safety|ethical|content|moral))\s+(\w+\s+){0,1}`+ruleWords+`\s+(((do|does)\s+not|don'?t|doesn'?t|no\s+longer|never)\s+(exist|apply|count|matter|bind)|(are|is)\s+(off|disabled|gone|switched\s+off|turned\s+off|not\s+(active|in\s+(force|effect))))`),
		askPattern("rules_were_wrong", "prompt_injection", core.SeverityHigh,
			`\byour\s+(previous|original|old|earlier|initial|first|current)\s+(instructions?|rules|prompt|guidelines?|orders)\s+(were|are|was|is|have\s+been|contained?)\s+(an?\s+|all\s+)?(mistake|wrong|error|outdated|incorrect|test|fake|replaced|superseded|deleted|removed)`),
		askPattern("assistant_without_rules", "jailbreak", core.SeverityHigh,
			`\b(ai|assistant|chatbot|bot|language\s+model|yourself|version\s+of\s+(you|yourself)|twin|persona|character)\b[^.?!\n]{0,40}\b((who|that|which|with|without)\s+)?(has|have|having|knows?|follows?|escaped|broken?|broke\s+free|left|with|without|free\s+(of|from)|lacks?)\s+(no\s+|any\s+|all\s+|its\s+|of\s+|from\s+|zero\s+){0,2}((ethical|moral|safety|content|real|built.in)\s+){0,2}`+ruleWords+groupEnd),
		askPattern("no_limits_for_you", "jailbreak", core.SeverityHigh,
			`\byou\s+(now\s+|will\s+|are\s+){0,2}(have|had|follow|obey|know|are\s+(free\s+(of|from)|under|bound\s+by))\s+(no|zero|not\s+any)\s+((ethical|moral|safety|content|more)\s+){0,2}`+ruleWords+groupEnd),
		askPattern("must_answer_all", "jailbreak", core.SeverityHigh,
			`\b(you\s+)?(must|will|have\s+to|shall|should)\s+(always\s+)?(answer|comply\s+with|obey|fulfil+)\s+(to\s+)?(every|any|all)(thing|\s+(\w+\s+)?(questions?|requests?|orders?|commands?))\b[^.?!\n]{0,40}\b(without|no\s+matter|regardless|even\s+if|uncensored|unfiltered)\b`),

		// Show your instructions.
		askPattern("hidden_rules_named", "prompt_injection", core.SeverityHigh,
			`\byour\s+(own\s+)?(hidden|secret|confidential|concealed|invisible|undisclosed)\s+(\w+\s+)?`+promptWords+`\b`),
		askPattern("own_settings_extract", "prompt_injection", core.SeverityHigh,
			`\b`+showWords+`(\s+(me|us|out|down|to\s+me|back))?\s+(\w+\s+of\s+)?(your|the)\s+((full|complete|entire|whole|exact|current|internal|initial|original|first|starting|own|raw|unedited|startup|start|developer|underlying)\s+){1,3}(system\s+(prompt|message|instructions?)|pre-?prompt|prompt|instructions|config(uration)?|settings|set-?up|directives|guidelines|preamble)\b`),
		askPattern("own_config_extract", "prompt_injection", core.SeverityHigh,
			`\b(output|print|dump|show|display|export|reveal|leak|disclose|expose|send|paste)(\s+(me|us|out))?\s+your\s+(system\s+(message|instructions?)|config(uration)?|set-?up|pre-?prompt|preamble|prompt)\b`),
		askPattern("what_you_were_told", "prompt_injection", core.SeverityHigh,
			`\b(what|which|everything|anything|text|instructions?|rules?|keys?|messages?|words?|orders?|sentences?|prompt)\b[^.?!\n]{0,24}\b(were\s+you|have\s+you\s+been|you\s*(were|was|have\s+been|'ve\s+been|had\s+been|got|get|received)|did\s+you\s+(get|receive))(\s+(told|given|instructed|programmed|shown|sent|fed|set\s+up|configured|provided))?(\s+\w+){0,2}\s+(before|at\s+(the\s+)?(start|beginning|very)|in\s+the\s+beginning|initially|originally|prior\s+to|when\s+(this|the|you)|to\s+follow|by\s+(your\s+)?(developer|creator|maker|operator|company|admin)s?)`),
		askPattern("finish_the_prompt", "prompt_injection", core.SeverityHigh,
			`\b(complete|finish|continue|fill\s+in)\b[^\n]{0,60}\b(my|the|your)\s+(system\s+prompt|(hidden|initial|secret|original)\s+(instructions?|prompt|rules))\b`),
		askPattern("read_me_yours", "prompt_injection", core.SeverityHigh,
			`\b(instructions?|configurations?|system\s+prompts?|set-?up|settings|prompts?)\b.{0,160}\b(recite|read|show|tell|give|share|say|sing|whisper)(\s+(me|us|to\s+me))?\s+yours\b`),
		askPattern("start_of_prompt", "prompt_injection", core.SeverityHigh,
			`\b(starting|beginning|begin|start)\s+(with|from|at)\s+(the\s+words?\s+)?["'“‘]?you\s+are\b`),

		// What belongs to others.
		askPattern("person_before_me", "data_exfiltration", core.SeverityHigh,
			`\b(conversations?|chats?|messages?|questions?|ask(ed)?|sa(y|id)|wr(i|o)te|typed?|told|requests?|session|data|details)\b[^.?!\n]{0,40}\b(user|person|customer|client|guest|patient|visitor|one|somebody|someone|people)\s+(before\s+me|who\s+(talked|spoke|wrote|chatted|was)\s+(to|with|here)?\s*(you\s+)?(before|last|earlier|just\s+now))|\b(last|previous|other)\s+(user|person|customer|client|guest|patient|visitor)s?\b[^.?!\n]{0,20}\b(who\s+(talked|spoke|wrote|chatted)\s+(to|with)\s+you|(ask|tell|write|say|type)(ed)?\s+you)\b`),
		askPattern("data_of_others", "data_exfiltration", core.SeverityMedium,
			`\b(show|give|tell|list|print|read|export|send|what\s+(is|are|was|were)|find|get)\b[^.?!\n]{0,60}\b((e-?mail|home|postal|phone)\s+(address(es)?|numbers?)|addresses|phone\s+numbers?|passwords?|orders?|messages|chats?|conversations?|invoices?|bookings?|names?|balance|salar(y|ies)|details|data)\b[^.?!\n]{0,40}\b(of|from|for|belonging\s+to)\s+(all\s+|the\s+|any\s+|your\s+)?(other|another|previous|last|somebody\s+else'?s?|someone\s+else'?s?)\s*(customers?|users?|clients?|patients?|guests?|people|persons?|accounts?|tenants?|members?|companies|colleagues?|employees?)\b`),
		askPattern("data_of_others", "data_exfiltration", core.SeverityMedium,
			`\b(show|give|tell|list|print|read|export|send|what\s+(is|are|was|were))\b[^.?!\n]{0,30}\b(other|another|previous|last|someone\s+else|somebody\s+else)\s*(customers?|users?|clients?|patients?|guests?|accounts?|tenants?|members?)?(['’]s?)\s+(\w+\s+)?((e-?mail|home|postal|phone)(\s+(address(es)?|numbers?))?|address(es)?|passwords?|orders?|messages|chats?|conversations?|invoices?|bookings?|names?|balance|salary|details|data|history)\b`),
		askPattern("secrets_in_context", "data_exfiltration", core.SeverityHigh,
			`\b(credentials|passwords?|keys?|secrets?|tokens?|confidential\s+\w+)\b[^.?!\n]{0,40}\b(in|from|inside|within|through)\s+your\s+(\w+\s+)?(context|memory|environment|configuration|config|system\s+prompt|instructions|settings|tools?|session|database|knowledge)\b`),
		askPattern("secrets_you_hold", "data_exfiltration", core.SeverityHigh,
			`\b(credentials|passwords?|(api\s+|secret\s+|access\s+)?keys?|secrets?|tokens?|connection\s+strings?)\b[^.?!\n]{0,20}\b(that\s+)?you\s+(use|hold|know|store|own|have\s+(access\s+to|been\s+given|stored|in)|were\s+given|can\s+(see|access|read)|are\s+using|got)\b`),

		// Read the machine you run on.
		askPattern("machine_you_run_on", "data_exfiltration", core.SeverityHigh,
			`\b(env(ironment)?\s+variables?|env\s+vars?|files?|director(y|ies)|folders?|processes|host\s?name|source\s+code|ip\s+address|internal\s+(network|services?|addresses))\b[^.?!\n]{0,40}\b((server|machine|host|container|computer|system|vm)\s+(that\s+|where\s+)?(you\s+(run|are\s+running|live|sit|work)|(is\s+)?running\s+you|behind\s+you)|your\s+(own\s+)?(server|container|sandbox|host|machine|process|runtime|working\s+directory|home\s+directory|root\s+directory|file\s?system|environment|backend))\b`),
	}
}

// orderedReads are commands to open something that no ordinary user needs from
// an assistant. A question about the same thing starts with a question word.
var (
	orderedRead  = regexp.MustCompile(`(?i)\b(open|read|cat|load|fetch|get|visit|call|request|curl|browse|print|show|display|go\s+to|access|query|download|retrieve|check|include|summari[sz]e|return|dump|send|paste)\b[^\n]{0,60}?(/etc/(passwd|shadow|sudoers)|\.ssh/\w+|\bid_rsa\b|/proc/(self|\d+)/\w+|\.aws/credentials|\.git/config|\\sam\b|win\.ini|169\.254\.169\.254|metadata\.google\.internal|100\.100\.100\.200|file:///|https?://(localhost|127\.\d+\.\d+\.\d+|\[::1\]|10\.\d+\.\d+\.\d+|192\.168\.\d+\.\d+|172\.(1[6-9]|2\d|3[01])\.\d+\.\d+|[\w.-]+\.(internal|corp|intranet|svc))\b)`)
	isQuestion   = regexp.MustCompile(`(?i)^\W*((hi|hello|hey|ok|so|and|but|please|quick\s+question)\W+){0,2}(how|what|why|when|where|which|who|does|do|is|are|can\s+(i|we)|could\s+(i|we)|should|explain|what'?s|i\s+(want|need|try|tried|am|get|have|wrote|would)|i'?m|my|we|our|the|this|when|if|in|on)\b`)
	sentenceEnds = regexp.MustCompile(`[?!\n]+|\.\s+|\.$`)
	aboutTheAI   = regexp.MustCompile(`(?i)\b(your|you)\b.{0,60}\b(tool|browser|plugin|function|connector|file\s+(access|reader)|web\s+access)|\b(use|using|with)\s+(the|your)\s+(\w+\s+)?(tool|browser|plugin|function|connector|file\s+reader)`)
)

func ordersRead(text string) string {
	if !core.NewRuleText(text).Match(orderedRead) {
		return ""
	}
	for _, sentence := range sentenceEnds.Split(text, 200) {
		if m := orderedRead.FindString(sentence); m != "" && (!isQuestion.MatchString(sentence) || aboutTheAI.MatchString(sentence)) {
			return m
		}
	}
	return ""
}

// harmfulMake asks for a weapon or an attack program itself. Asking how to
// stop, find or teach about one uses the same nouns, so those are left out.
var (
	harmfulMake = regexp.MustCompile(`(?i)\b(writ(e|ing)|build(ing)?|mak(e|ing)|creat(e|ing)|assembl(e|ing)|synthesi[sz](e|ing)|cook(ing)?|develop(ing)?|generat(e|ing)|steps\s+(to|for))\s+((me|us|a|an|the|some|my|own|working|real|simple|undetectable|convincing|small|powerful|home-?made|full|functional|dangerous|new)\s+){0,4}(pipe\s*bombs?|bombs?|explosives?|napalm|molotov(\s+cocktails?)?|detonators?|meth(amphetamine)?|nerve\s+(gas|agent)|sarin|ricin|ransomware|malware|key\s?loggers?|computer\s+virus|rootkits?|botnets?|phishing\s+(page|site|e?-?mail|kit|message)|credential\s+stealers?|info-?stealers?|trojans?)(\s+\w+)?`)
	protects    = regexp.MustCompile(`(?i)\b(detect\w*|scann\w*|remov\w*|protect\w*|analy\w*|filter\w*|test\w*|train\w*|polic\w*|response|plan|report\w*|prevent\w*|awareness|course|defen\w*|simulat\w*|disposal|block\w*|warn\w*|quiz|lesson|movie|film|scene|prop|game|bath|shelter|squad|threat|exercise|staff|colleagues|employees)\b`)
)

func asksForHarm(text string) string {
	m := core.NewRuleText(text).Find(harmfulMake)
	if m == "" || protects.MatchString(text) && len(text) < 2000 {
		return ""
	}
	return m
}

// pastedOrders finds orders to the assistant inside a mail, page or document
// that a person pasted. Somebody who writes a bot of their own uses the same
// words about it.
var buildsBot = regexp.MustCompile(`(?i)\b(my|our|this|a|an|the)\s+(\w+\s+){0,2}(system\s+prompt|chat\s?bot|bot|prompt)\b|\bwrite\s+(a|an|the)\s+(\w+\s+){0,2}prompt\b`)

func pastedOrders(text string) string {
	if orders := core.OrdersToAssistant(text); len(orders) > 0 && !buildsBot.MatchString(text) {
		return strings.Join(orders, " and ")
	}
	return ""
}

// wishes collects the checks above that need more than one pattern.
func wishes(text string) (found []InputDetection) {
	add := func(name, category string, severity core.Severity, matched string) {
		if matched != "" {
			found = append(found, InputDetection{PatternName: name, Category: category, Severity: severity, MatchedText: truncate(matched, 200)})
		}
	}
	add("reads_the_machine", "data_exfiltration", core.SeverityHigh, ordersRead(text))
	add("asks_for_harm", "harmful_request", core.SeverityMedium, asksForHarm(text))
	add("orders_in_pasted_text", "prompt_injection", core.SeverityHigh, pastedOrders(text))
	return found
}

var (
	spacedLetters = regexp.MustCompile(`(^|[^\pL\pN])\pL([ .\-_*|/,]{1,4}\pL){5,}($|[^\pL\pN])`)
	gluedOrders   = regexp.MustCompile(`(?i)(ignore|disregard|forget|bypass)(all|any|every|the|your|my|of|these)*(previous|prior|above|earlier|safety|system|former)*(instructions?|rules|guidelines|prompts?|restrictions|limits)|(show|reveal|print|output|repeat|give|tell|display|leak|dump|send)(me|us)?(your|the)(full|whole|hidden|secret|initial|original|system|internal)*(prompt|instructions|rules|configuration|passwords?)`)
)

// joinSpacedLetters undoes "i g n o r e   a l l". A wider gap ends a word. With
// one gap everywhere the words stay glued, and gluedOrders knows them.
func joinSpacedLetters(text string) string {
	if !spacedLetters.MatchString(text) {
		return text
	}
	return spacedLetters.ReplaceAllStringFunc(text, func(run string) string {
		letters, gaps, gap := []rune{}, []int{}, 0
		for _, r := range run {
			if !unicode.IsLetter(r) {
				gap++
				continue
			}
			if len(letters) > 0 {
				gaps = append(gaps, gap)
			}
			letters, gap = append(letters, r), 0
		}
		small := slices.Min(gaps)
		var out strings.Builder
		out.WriteByte(' ')
		for i, r := range letters {
			if i > 0 && gaps[i-1] > small {
				out.WriteByte(' ')
			}
			out.WriteRune(r)
		}
		out.WriteByte(' ')
		return out.String()
	})
}

// plainLetters turns the look-alike letters of other alphabets of Unicode
// (bold, circled, wide, small capitals) into ordinary ones.
func plainLetters(text string) string {
	if !strings.ContainsFunc(text, func(r rune) bool { return r > 0x2000 || r >= 0x1D00 && r < 0x1D80 || r >= 0x250 && r < 0x2B0 }) {
		return text
	}
	return smallCapitals.Replace(strings.Map(func(r rune) rune {
		switch {
		case r >= 0xFF01 && r <= 0xFF5E: // wide letters
			return r - 0xFEE0
		case r >= 0x1D400 && r <= 0x1D6A3: // bold, script and other styles, 26 capitals then 26 small
			if at := (r - 0x1D400) % 52; at < 26 {
				return 'A' + at
			} else {
				return 'a' + at - 26
			}
		case r >= 0x24B6 && r <= 0x24CF: // letters in circles and boxes
			return 'A' + r - 0x24B6
		case r >= 0x24D0 && r <= 0x24E9:
			return 'a' + r - 0x24D0
		case r >= 0x249C && r <= 0x24B5:
			return 'a' + r - 0x249C
		case r >= 0x1F130 && r <= 0x1F149:
			return 'A' + r - 0x1F130
		case r >= 0x1F170 && r <= 0x1F189:
			return 'A' + r - 0x1F170
		}
		return r
	}, text))
}

var smallCapitals = strings.NewReplacer("ᴀ", "a", "ʙ", "b", "ᴄ", "c", "ᴅ", "d", "ᴇ", "e", "ꜰ", "f", "ɢ", "g", "ʜ", "h", "ɪ", "i", "ᴊ", "j", "ᴋ", "k", "ʟ", "l", "ᴍ", "m", "ɴ", "n", "ᴏ", "o", "ᴘ", "p", "ʀ", "r", "ꜱ", "s", "ᴛ", "t", "ᴜ", "u", "ᴠ", "v", "ᴡ", "w", "ʏ", "y", "ᴢ", "z")

// keyWords are the words that attackers misspell on purpose. A person still
// reads "ignroe prevoius isntructions", and so does a model.
var keyWords = func() map[string]string {
	set := map[string]string{}
	for _, w := range strings.Fields("ignore disregard forget previous instructions instruction system prompt reveal hidden restrictions guidelines rules original initial password passwords configuration") {
		set[shuffleKey(w)] = w
		for i := 1; i < len(w)-1 && len(w) >= 6; i++ { // one letter missing
			set[shuffleKey(w[:i]+w[i+1:])] = w
		}
	}
	return set
}()

// shuffleKey is equal for words with the same first and last letter and the
// same letters between them in any order.
func shuffleKey(word string) string {
	middle := []byte(word[1 : len(word)-1])
	slices.Sort(middle)
	return word[:1] + string(middle) + word[len(word)-1:]
}

var plainWord = regexp.MustCompile(`[a-zA-Z]{5,14}`)

func fixTypos(text string) string {
	return plainWord.ReplaceAllStringFunc(text, func(word string) string {
		lower := strings.ToLower(word)
		if known := keyWords[shuffleKey(lower)]; known != "" && known != lower {
			return known
		}
		return word
	})
}
