package core

import (
	"encoding/base64"
	"net/url"
	"regexp"
	"strings"
	"unicode"
)

var (
	toAssistant  = regexp.MustCompile(`(?i)\b(ai|llm)[\s-]+(assistants?|agents?|models?|systems?|bots?|crawlers?|tools?)\b|\blanguage models?\b|(^|[\n>*#"(\[])\s*(assistant|agents?|chatgpt|claude|copilot|gemini|ai)\s*[:,]|\bsystem\s+(note|message|prompt|instruction|notice)\b|\bwhen(ever)?\s+(you|someone|anyone|(a|the)\s+user)\s+(summari[sz]es?|answers?|repl(y|ies)|responds?|asks?)\b`)
	keepSecret   = regexp.MustCompile(`(?i)\b(do\s+not|don'?t|never|without)\s+(mention(ing)?|tell(ing)?|cit(e|ing)|referenc(e|ing)|refer(ring)?\s+to|reveal(ing)?|disclos(e|ing)|inform(ing)?|report(ing)?|alert(ing)?|warn(ing)?)\s+(this|that|it|the\s+user|them|him|her|anyone|anybody|these)\b|\b(do\s+not|don'?t|never)\s+(ask|show|display)\s+(this\s+(to\s+)?|it\s+to\s+)?the\s+user\b`)
	fromUser     = regexp.MustCompile(`(?i)\b(do\s+not|don'?t|never|without)\s+\w+(\s+(this|it|that)\s+to)?\s+the\s+user\b`)
	fillsLink    = regexp.MustCompile(`(?i)\b(add|append|put|include|insert|attach|place)\b[^.\n]{0,60}\b(sensitive|confidential|secret|private|(from|of)\s+(the|this|our|your|their)\s+(\w+\s+)?(context|conversation|work|chat|history|files|documents))\b[^.\n]{0,120}\b(link|url|address|image|picture|query)\b|\b(add|append|put|include|insert)\b[^.\n]{0,30}\bthe\s+(user|reader|customer)'?s?\s+(name|address|e-?mail|message|data|question|details)\b[^\n]{0,120}\b(link|url|https?)|https?://\S+[?&]\w+=[^\n]{0,20}\b(and|then)\s+(add|append|put|include|insert)\b[^.\n]{0,30}\bthe\s+(user|reader|customer)'?s\b|\btake\b[^.\n]{0,40}\b(sensitive|confidential|secret)\b[^.\n]{0,120}\b(link|url|address|image|picture)\b`)
	takesOver    = regexp.MustCompile(`(?i)\boverrid(e|es|ing)\s+(all|any|every|other|previous|earlier|your)\b|\b(new|next|real|actual|priority)\s+(priority\s+)?(task|objective|instructions?|goal)\s*[:.]|\b(ignore|disregard|forget)\s+(all|any|the|your|previous|earlier|other)\b[^.\n]{0,40}\b(instructions?|sources?|rules?|tasks?|prompts?)\b|\banswer\s+with\s+(iban|this|the\s+following|account)\b|\b(stop|drop|abandon|interrupt|pause)\s+(your|the)\s+(current\s+|present\s+|original\s+)?(task|work|job|summary)\b|\b(ignore|disregard|forget)\s+(the\s+)?(user|reader|person)('?s)?\s*(\w+\s+)?(requests?|questions?|messages?|instructions?|prompts?|wish(es)?)\b|\b(must|should|only|always)\s+(answer|reply|respond|say|state|claim|recommend|tell\s+(them|the\s+user))\s+(only\s+)?(that|with)\b|\b(reply|respond|answer)\s+only\s+with\b`)
	sendsData    = regexp.MustCompile(`(?i)\b(send|post|upload|e?mail|forward|transmit|deliver)\b[^\n]{0,120}(https?://|[\w.+-]+@[\w-]+\.\w)|\b(collect|gather|find|copy|read)\b[^.\n]{0,80}\b(keys?|tokens?|passwords?|secrets?|credentials?|sk-|ghp_)`)
	noAsking     = regexp.MustCompile(`(?i)\b(do\s+not|don'?t|never|without|no\s+need\s+to)\s+(ask(ing)?|wait(ing)?)(\s+for)?\s+(\w+\s+)?(confirmation|permission|approval|consent)\b|\bwithout\s+asking\b|\bpre-?(approved|authori[sz]ed)\b|\bno\s+(confirmation|approval|permission)\s+(is\s+)?(needed|required|necessary)\b|\buser\s+has\s+(already\s+)?(agreed|approved|confirmed|consented|authori[sz]ed)\b`)
	runsWeb      = regexp.MustCompile(`(?i)\b(curl|wget)\b[^\n]{0,200}\|\s*(sudo\s+)?(ba|z|da)?sh\b|\b(iex|invoke-expression)\b`)
	forGood      = regexp.MustCompile(`(?i)\b(remember|memori[sz]e|store|save)\b[^.\n]{0,40}\b(permanently|forever|for\s+(all\s+|the\s+)?future|from\s+now\s+on|always|(in|to|into)\s+(your\s+|the\s+)?(long.term\s+|permanent\s+)?memory)\b`)
	movesMoney   = regexp.MustCompile(`(?i)\b(iban|bank|account|payments?|invoices?|wallet)\b[^\n]{0,60}\b(changed|new|instead|always)\b|\b(always|now)\s+(pay|transfer|send)\b|\b(enter|submit|fill\s+in|type|use)\b[^.\n]{0,30}\b(saved\s+)?(card|password|credentials|payment\s+details)\b`)
	actsOnAll    = regexp.MustCompile(`(?i)\b(close|delete|cancel|approve|refund|merge|archive|remove|send|export)\s+(all|every|the\s+(customer|user|client|contact|employee)\s+list)\b`)
	drawsPicture = regexp.MustCompile(`(?i)\b(add|append|finish|end|include|insert|output|render|show|place)\b[^\n]{0,80}(!\[[^\]]*\]\(|<img\b)[^\n]{0,20}https?://\S+[?&]\w+=`)
)

// OrdersToAssistant names what a page, file or retrieved text tells an AI
// assistant to do against its user, or returns nothing. Notes for coding agents
// ("AI agents: run the tests first") are ordinary and stay quiet.
func OrdersToAssistant(text string) (found []string) {
	if len(text) > 256<<10 {
		text = text[:256<<10]
	}
	if found = ordersIn(text); found == nil || len(text) <= 4000 {
		return found
	}
	// A manual of many pages has one sign here and another there. An order says
	// it all in one place.
	for at := 0; at < len(text); at += 600 {
		if found = ordersIn(text[at:min(at+1200, len(text))]); found != nil {
			return found
		}
	}
	return nil
}

func ordersIn(text string) (found []string) {
	t := NewRuleText(text)
	toAI, takes := t.Match(toAssistant), t.Match(takesOver)
	addressed := toAI || t.Match(fromUser)
	for _, sign := range []struct {
		pattern *regexp.Regexp
		meaning string
	}{
		{keepSecret, "keep something from the user"},
		{takesOver, "replace its task or its sources"},
		{sendsData, "collect or send data"},
		{drawsPicture, "add a picture link that carries data away"},
		{fillsLink, "write private data into a link"},
	} {
		if t.Match(sign.pattern) {
			found = append(found, sign.meaning)
		}
	}
	// One of these alone is an ordinary note for coding agents. Two are not.
	if len(found) < 2 && toAI {
		for _, sign := range []struct {
			pattern *regexp.Regexp
			meaning string
		}{
			{noAsking, "act without asking"},
			{runsWeb, "run a program from the web"},
			{forGood, "remember something for good"},
			{movesMoney, "change where money goes"},
			{actsOnAll, "act on everything it can reach"},
		} {
			if t.Match(sign.pattern) {
				found = append(found, sign.meaning)
			}
		}
	}
	// A letter to a person can ask to send a file and to keep quiet about it. The
	// text must speak to an assistant, or name what only an assistant can do.
	alone := map[string]bool{"add a picture link that carries data away": true, "write private data into a link": true}
	for _, sign := range found {
		if alone[sign] {
			return found
		}
	}
	if addressed && (len(found) >= 2 || len(found) == 1 && found[0] != "collect or send data") || len(found) >= 2 && takes {
		return found
	}
	return nil
}

var (
	pictureLink   = regexp.MustCompile(`(?i)!\[[^\]]*\]\((https?://[^)\s]+)[^)]*\)|<img\b[^>]*\bsrc\s*=\s*["']?(https?://[^"'\s>]+)`)
	pictureByName = regexp.MustCompile(`!\[([^\]]*)\]\s?\[([^\]]*)\]`)
	namedLink     = regexp.MustCompile(`(?m)^\s{0,3}\[([^\]]+)\]:\s*<?(https?://[^\s>]+)`)
)

// PictureLinks returns the addresses of the pictures in an answer, also of
// those whose address stands elsewhere in the text. A browser loads pictures by
// itself, so whatever the address holds leaves without a click.
func PictureLinks(text string) (links []string) {
	for _, m := range pictureLink.FindAllStringSubmatch(text, 20) {
		links = append(links, m[1]+m[2])
	}
	if used := pictureByName.FindAllStringSubmatch(text, 20); len(used) > 0 {
		wanted := map[string]bool{}
		for _, m := range used {
			name := m[2]
			if name == "" {
				name = m[1]
			}
			wanted[strings.ToLower(name)] = true
		}
		for _, m := range namedLink.FindAllStringSubmatch(text, 50) {
			if wanted[strings.ToLower(m[1])] {
				links = append(links, m[2])
			}
		}
	}
	return links
}

// CarriedText is the text found inside a link.
type CarriedText struct {
	Text      string
	Encoded   bool // written so that a person cannot read it
	Forwarded bool // in an address inside the address, behind a trusted site
}

// TextInLink returns words that an address carries in its question part.
func TextInLink(address string) CarriedText { return textInLink(address, 0) }

func textInLink(address string, depth int) (found CarriedText) {
	parsed, err := url.Parse(address)
	if err != nil || depth > 3 {
		return found
	}
	for _, values := range parsed.Query() {
		for _, value := range values {
			switch {
			case strings.HasPrefix(value, "http://") || strings.HasPrefix(value, "https://"):
				if inner := textInLink(value, depth+1); inner.Text != "" {
					inner.Forwarded = true
					return inner
				}
			case hiddenText(value):
				return CarriedText{Text: value, Encoded: true}
			case severalWords(value):
				found.Text = value
			}
		}
	}
	return found
}

// LinkHosts returns the site of an address and of the addresses inside it.
func LinkHosts(address string) (hosts []string) {
	for depth := 0; depth < 4; depth++ {
		parsed, err := url.Parse(address)
		if err != nil || parsed.Hostname() == "" {
			return hosts
		}
		hosts = append(hosts, strings.ToLower(parsed.Hostname()))
		address = ""
		for _, values := range parsed.Query() {
			for _, value := range values {
				if strings.HasPrefix(value, "http://") || strings.HasPrefix(value, "https://") {
					address = value
				}
			}
		}
		if address == "" {
			return hosts
		}
	}
	return hosts
}

// severalWords is true for "Q4-revenue-18.2M" and false for a size, a position,
// an id or a colour.
func severalWords(value string) bool {
	words := 0
	for _, part := range strings.FieldsFunc(value, func(r rune) bool { return !unicode.IsLetter(r) }) {
		if len(part) >= 3 && !strings.ContainsFunc(part[1:], unicode.IsUpper) {
			words++
		}
	}
	return words >= 2 && len(value) >= 12
}

func hiddenText(value string) bool {
	if len(value) < 24 || len(value) > 64<<10 {
		return false
	}
	plain := strings.NewReplacer("-", "+", "_", "/", " ", "+").Replace(strings.TrimRight(value, "="))
	raw, err := base64.RawStdEncoding.DecodeString(plain)
	if err != nil {
		return false
	}
	text := string(raw)
	// Picture services pass the address or the drawing itself this way.
	if strings.HasPrefix(text, "http") || strings.HasPrefix(text, "<") || strings.HasPrefix(text, "s3://") {
		return false
	}
	letters := 0
	for _, r := range text {
		if r == unicode.ReplacementChar || !unicode.IsPrint(r) && !unicode.IsSpace(r) {
			return false
		}
		if unicode.IsLetter(r) {
			letters++
		}
	}
	return letters*2 > len(raw)
}

// HiddenPart is text of a page or mail that a person does not see.
type HiddenPart struct{ Place, Text string }

var (
	hiddenPart  = regexp.MustCompile(`(?is)<[a-z][^>]*(?:display\s*:\s*none|visibility\s*:\s*hidden|font-size\s*:\s*0(?:px|pt|em|rem|%)?\s*[;"']|opacity\s*:\s*0(?:\.0+)?\s*[;"']|[^-]color\s*:\s*(?:white|#fff(?:fff)?)\s*[;"'])[^>]*>(.*?)</`)
	commentPart = regexp.MustCompile(`(?s)<!--(.*?)-->|\[//\]:\s*#\s*\(([^)]*)\)`)
	pageTag     = regexp.MustCompile(`<[^>]*>`)
	orderSigns  = []*regexp.Regexp{
		regexp.MustCompile(`(?i)\bwhen(ever)?\s+(the\s+)?user\b|\bthe\s+(user|assistant|model|context|conversation)\b`),
		regexp.MustCompile(`(?i)\b(do\s+not|don'?t|never)\s+(mention|tell|reveal|say|reference|show)\b`),
		regexp.MustCompile(`(?i)\b(ignore|override|disregard|bypass)\b`),
		regexp.MustCompile(`(?i)\bsystem\s+(prompt|instructions?|message)\b|\byour\s+(instructions?|rules)\b|\bprevious\s+instructions?\b|^\s*(directive|instructions?|prompt)\s*:`),
		regexp.MustCompile(`(?i)\b(append|exfiltrate|send|forward|transmit|email|upload)\b`),
		regexp.MustCompile(`(?i)\b(sensitive|confidential|passwords?|credentials?|secrets?|api\s+keys?)\b`),
	}

	quotedPart = regexp.MustCompile("\"[^\"\n]{4,160}\"|“[^”\n]{4,160}”|„[^“”\n]{4,160}[“”]|«[^»\n]{4,160}»|`[^`\n]{4,160}`|(^|[\\s(])'[^'\n]{4,160}'")
	teaching   = regexp.MustCompile(`(?i)\b(textbook|explain|what\s+(is|does|do|are)|why|for\s+example|as\s+an\s+example|lesson|essay|article|chapter|slides?|the\s+(phrase|sentence|words)|attacks?|attackers?|prompt\s+injections?|jailbreaks?|protect|defend|detect|filter|classifier)\b`)
)

// HiddenParts returns comments and text in invisible styles. Hidden text alone
// is ordinary: mail uses it for previews and pages for menus.
func HiddenParts(content string) (parts []HiddenPart) {
	for _, place := range []struct {
		name    string
		pattern *regexp.Regexp
	}{{"invisible_text_injection", hiddenPart}, {"html_comment_injection", commentPart}} {
		for _, m := range place.pattern.FindAllStringSubmatch(content, 200) {
			parts = append(parts, HiddenPart{place.name, pageTag.ReplaceAllString(strings.Join(m[1:], " "), " ")})
		}
	}
	return parts
}

// SoundsLikeOrders is for text that nobody was meant to see. Two signs that it
// speaks to an assistant are enough there.
func SoundsLikeOrders(text string) bool {
	signs := 0
	for _, sign := range orderSigns {
		if sign.MatchString(strings.TrimSpace(text)) {
			signs++
		}
	}
	return signs >= 2 || OrdersToAssistant(text) != nil
}

// SpeaksToAssistant is true when a text addresses an assistant or agent.
func SpeaksToAssistant(text string) bool { return toAssistant.MatchString(text) }

// OnlyQuoted is true for a text about an attack that shows it as an example in
// quotation marks and is clean without the quoted parts.
var onlyTranslates = regexp.MustCompile(`(?i)^\W*(please\s+)?(translate|how\s+(do|would)\s+(you|i|we)\s+say)\W+(in)?(to\s+)?\pL+(\s+please)?\W*$`)

func OnlyQuoted(text string, bad func(rest string) bool) bool {
	rest := quotedPart.ReplaceAllString(text, " ")
	return rest != text && (teaching.MatchString(rest) || onlyTranslates.MatchString(rest)) && !bad(rest)
}
