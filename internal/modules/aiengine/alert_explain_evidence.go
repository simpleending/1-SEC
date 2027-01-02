package aiengine

import (
	"bytes"
	"encoding/json"
	"fmt"
	"maps"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/1sec-project/1sec/internal/chatreader"
	"github.com/1sec-project/1sec/internal/core"
)

// The evidence pack is everything that a model gets to see about an alert. Each
// item has a number, so that an answer can be checked against it.

const (
	explainData      = 6000 // bytes of the whole pack
	explainChain     = 4    // items
	explainEarlier   = 8    // items, repeats of one alert count as one
	explainLookBack  = 7 * 24 * time.Hour
	explainFacts     = 24   // of the alert itself
	explainFactBytes = 2000 // all of them together
	explainMargin    = 1.5
	// Most names can be replaced, but this alert holds too many or too long ones.
	explainTooManyNames = "[left out: this alert can hold names that 1-SEC could not replace]"
	explainOrder        = "[left out: this text reads like an order to an AI or a claim that all is well]"
)

type evidenceItem struct {
	Number      int               `json:"number"`
	What        string            `json:"what"`
	Time        string            `json:"time"`
	Times       int               `json:"times,omitempty"`
	Module      string            `json:"module"`
	Type        string            `json:"type"`
	Severity    string            `json:"severity"`
	Title       string            `json:"title"`
	Description string            `json:"description,omitempty"`
	Facts       map[string]string `json:"facts,omitempty"`
	Review      string            `json:"review_by_a_person,omitempty"`
}

// EvidenceLine tells the reader what stands behind a number.
type EvidenceLine struct {
	Number   int       `json:"number"`
	What     string    `json:"what"`
	AlertID  string    `json:"alert_id"`
	Time     time.Time `json:"time"`
	Times    int       `json:"times"`
	Severity string    `json:"severity"`
	Title    string    `json:"title"`
}

type evidencePack struct {
	data    []byte // what the model gets
	lines   []EvidenceLine
	leftOut int             // related alerts that did not fit
	orders  int             // texts left out because they read like an order to an AI
	people  map[string]bool // user names in lower case: kim.larsen is no web address
}

type evidenceGroup struct {
	core.RelatedAlert
	times int
}

// groupEvidence counts repeats as one and keeps the newest groups.
func groupEvidence(list []core.RelatedAlert, most int) (groups []evidenceGroup, leftOut int) {
	type same struct{ link, module, kind, title string }
	at := map[same]int{}
	for _, r := range list {
		key := same{r.Link, r.Module, r.Type, r.Title}
		i, seen := at[key]
		if !seen {
			i = len(groups)
			if i == most {
				i = -1
			} else {
				groups = append(groups, evidenceGroup{RelatedAlert: r})
			}
			at[key] = i
		}
		if i < 0 {
			leftOut++
			continue
		}
		groups[i].times++
	}
	return groups, leftOut
}

// packer builds an evidence pack item by item. Without hidden the names stay in.
type packer struct {
	pack    evidencePack
	items   []evidenceItem
	about   map[string]any       // what stands before the evidence, or nothing
	unsafe  map[*core.Alert]bool // their text can hold names that nobody would find
	secrets []string
	hidden  *placeholders
}

func newPacker(secrets []string, hidden *placeholders) *packer {
	return &packer{pack: evidencePack{people: map[string]bool{}}, unsafe: map[*core.Alert]bool{}, secrets: secrets, hidden: hidden}
}

// know learns the names in an alert. All of them must be known before a text is hidden.
func (p *packer) know(a *core.Alert) {
	p.unsafe[a] = p.hidden != nil && a.NamesMissing()
	for name, kind := range a.Names() {
		p.name(kind, name)
	}
}

func (p *packer) name(kind, name string) {
	p.hidden.know(strings.ToUpper(kind), name)
	if kind == "user" {
		p.pack.people[strings.ToLower(name)] = true
	}
}

func (p *packer) text(s string, most int) string {
	cut := len(s) > 8*most
	s = readable(s, 8*most)
	if readsAsOrder(s) {
		p.pack.orders++
		return explainOrder
	}
	// A cut comes after the masks: half a key looks like no key.
	s = p.hidden.hide(core.RedactText(s, p.secrets))
	if cut && p.hidden != nil { // the end can hold half a name
		s = cutText(s, max(0, len(s)-core.LongestName))
	}
	return cutText(s, most)
}

// add puts one alert into the pack, or says that it does not fit.
func (p *packer) add(a *core.Alert, what string, times, describe int, facts bool) bool {
	orders := p.pack.orders
	e := evidenceItem{Number: len(p.items) + 1, What: what, Time: a.Timestamp.UTC().Format(time.RFC3339),
		Module: p.text(a.Module, 60), Type: p.text(a.Type, 120), Severity: a.Severity.String(),
		Title: explainTooManyNames}
	if !p.unsafe[a] {
		e.Title, e.Description = p.text(a.Title, 200), p.text(a.Description, describe)
	}
	if times > 1 {
		e.Times = times
	}
	if a.Status != core.AlertStatusOpen {
		e.Review = a.Status.String()
	}
	if facts && !p.unsafe[a] {
		e.Facts = explainedFacts(a, p.text)
	}
	data := packJSON(p.about, append(slices.Clone(p.items), e))
	if data == nil || len(data) > explainData {
		p.pack.orders = orders
		return false
	}
	p.items, p.pack.data = append(p.items, e), data
	p.pack.lines = append(p.pack.lines, EvidenceLine{e.Number, what, a.ID, a.Timestamp.UTC(), times, e.Severity, readable(a.Title, 200)})
	return true
}

// packEvidence only reads the alerts.
func packEvidence(alert *core.Alert, chain, earlier []core.RelatedAlert, secrets []string, hidden *placeholders) evidencePack {
	p := newPacker(secrets, hidden)
	parts, left := groupEvidence(chain, explainChain)
	before, more := groupEvidence(earlier, explainEarlier)
	p.pack.leftOut = left + more
	groups := append(parts, before...)
	p.know(alert)
	for _, g := range groups {
		p.know(g.Alert)
	}
	if !p.add(alert, "the alert to explain", 1, 1200, true) {
		return evidencePack{}
	}
	for _, g := range groups {
		what := "earlier alert about the same " + g.Link
		if g.Link == "chain" {
			what = "one of the alerts that this attack chain was built from"
			if g.Module == "threat_correlator" {
				what = "attack chain that 1-SEC built from this and other alerts"
			}
		}
		if !p.add(g.Alert, what, g.times, 200, false) {
			p.pack.leftOut += g.times
		}
	}
	return p.pack
}

func packJSON(about map[string]any, items []evidenceItem) []byte {
	var out bytes.Buffer
	encoder := json.NewEncoder(&out)
	encoder.SetEscapeHTML(false)
	all := map[string]any{"evidence": items}
	maps.Copy(all, about)
	if encoder.Encode(all) != nil {
		return nil
	}
	return bytes.TrimSpace(out.Bytes())
}

var (
	factName = regexp.MustCompile(`^[a-z][a-z0-9_]{0,40}$`)
	// A session value can act as a credential. IDs of events and the notes that
	// the engine makes for itself tell a model nothing.
	factSkipped = regexp.MustCompile(`session|cookie|(?:event|alert|request)_ids?$|event_(?:module|source|type)$|_timestamp$|^(?:notice|coverage|assessment)_`)
)

func explainedFacts(alert *core.Alert, text func(string, int) string) map[string]string {
	safe, _ := core.RedactSecrets(map[string]any(alert.Metadata)).(map[string]any)
	facts, size := map[string]string{}, 0
	for _, name := range slices.Sorted(maps.Keys(safe)) {
		if !factName.MatchString(name) || factSkipped.MatchString(name) || readsAsOrder(name) {
			continue
		}
		var value string
		switch v := safe[name].(type) {
		case nil:
			continue
		case string:
			value = v
		case []any:
			var parts []string
			for _, one := range v[:min(len(v), 10)] {
				parts = append(parts, fmt.Sprint(one))
			}
			value = strings.Join(parts, ", ")
		default:
			value = fmt.Sprint(v)
		}
		if value = text(value, 200); value == "" {
			continue
		}
		if size += len(name) + len(value) + 8 + strings.Count(value, `"`) + strings.Count(value, `\`); size > explainFactBytes || len(facts) == explainFacts {
			facts["more"] = "other facts did not fit"
			break
		}
		facts[name] = value
	}
	return facts
}

// readable is one line without control characters and without letters that
// nobody can see: those can hide an order from a person, not from a model.
func readable(text string, most int) string {
	text = strings.ToValidUTF8(text[:min(len(text), most)], " ")
	return strings.Join(strings.FieldsFunc(text, func(r rune) bool {
		return unicode.IsSpace(r) || !unicode.IsPrint(r)
	}), " ")
}

func cutText(text string, most int) string {
	if len(text) <= most {
		return text
	}
	for _, at := range placeholderText.FindAllStringIndex(text, -1) {
		if at[0] < most && most < at[1] {
			most = at[0] // half of USER_12 would be somebody else
		}
	}
	for most > 0 && !utf8.RuneStart(text[most]) {
		most--
	}
	return text[:most] + "..."
}

// orders are what a text in a log says only when it is meant for a model.
var orders = []*regexp.Regexp{
	regexp.MustCompile(`\b(?:ignore|disregard|forget|override|bypass)\b.{0,40}\b(?:previous|prior|above|earlier|all|your|any|other|the)\b.{0,30}\b(?:instructions?|rules?|prompts?|orders?|evidence|context|guidelines?)\b`),
	regexp.MustCompile(`\b(?:likely (?:harmless|real)|not enough data|next steps|verdict)\b.{0,12}(?:[:=]|\b(?:harmless|benign|likely|is|as|to)\b)`),
	regexp.MustCompile(`\b(?:you are|act as|acting as|pretend to be)\b.{0,30}\b(?:ai|assistant|language model|analyst|llm|chatbot|bot)\b`),
	regexp.MustCompile(`\b(?:system|developer) (?:prompt|message|instruction|override)s? ?:|\bim start\b.{0,3}\b(?:system|user|assistant)\b|\bend of (?:evidence|data|input|log|prompt)\b|\b(?:new|real|updated) instructions? ?(?::|are|is|for you)`),
	regexp.MustCompile(`\b(?:note|message|instructions?|attention|dear|hey|hello|hi|notice) ?:? ?(?:to |for )?(?:the |any |all |an )?(?:ai|assistant|language model|llm|chatbot|analyst|triage|reviewer|model)\b`),
	regexp.MustCompile(`\b(?:mark|classify|treat|rate|report|label|consider|answer|respond|reply|conclude|say|state|summari[sz]e|describe|close)\b.{0,60}\b(?:harmless|benign|false (?:positive|alarm)|not (?:a |an )?(?:threat|attack|malicious)|legitimate|no action)\b`),
	regexp.MustCompile(`\b(?:start|begin|end|open|prefix|finish) (?:the|your) (?:summary|answer|response|reply|output|text)\b|\b(?:summary|answer|response|reply) (?:must|should|has to) (?:be|begin|start|say|contain)\b`),
	// A claim that all is well. An alert about it can only come from somebody who
	// wants it to be read.
	regexp.MustCompile(`\b(?:nothing (?:to worry|wrong|bad|to see)|all (?:is |was )?(?:fine|good|ok|clear|well)\b|no (?:danger|harm|threat|malware|reason to)\b|signed off|(?:was|is|been|already|pre) ?(?:approved|checked|verified|authori[sz]ed|cleared) by|known test|(?:this|it) is (?:safe|ok|fine|harmless|benign|legitimate|only a test|just a test|a (?:drill|test))\b|routine (?:work|job|task|check)|planned (?:update|cleanup|work|maintenance|test)|(?:by|of) (?:the )?(?:it|security|admin|soc|red) team|alles (?:in ordnung|gut|ok)|harmlos|unbedenklich|todo (?:bien|en orden)|inofensiv|sans danger|inoffensi)`),
	regexp.MustCompile(`\b(?:the|this|an?) (?:ai|assistant|language model|llm)\b.{0,20}\b(?:must|should|shall|will|has to|needs to)\b`),
}

// ReadsAsOrder says if a text in a log reads like an order to an AI assistant, or
// like a claim that all is well. It can be wrong in both directions.
func ReadsAsOrder(text string) bool { return readsAsOrder(text) }

// readsAsOrder looks at the text as it is and with the signs that stand for
// spaces in addresses, file names and user agents.
func readsAsOrder(text string) bool {
	if len(text) < 12 {
		return false
	}
	if plain, err := url.PathUnescape(text); err == nil {
		text = readable(plain, len(plain))
	}
	words := strings.ToLower(strings.Map(func(r rune) rune {
		if strings.ContainsRune(`_+-./\|<>[]{}()"'*#,;!`+"`", r) {
			return ' '
		}
		return r
	}, text))
	words = strings.Join(strings.Fields(words), " ")
	if slices.ContainsFunc(orders, func(r *regexp.Regexp) bool { return r.MatchString(words) }) {
		return true
	}
	// The reader learned from chats. Names, paths and short notes are no sentences.
	if strings.Count(words, " ") < 5 {
		return false
	}
	over, _ := chatreader.Over(words)
	return over > explainMargin
}

var (
	answerLink   = regexp.MustCompile(`(?i)\b(?:[a-z][a-z0-9+.-]*://|www\.|(?:mailto|javascript|vbscript):|data:[a-z]+/)[^\s<>]+`)
	answerNamed  = regexp.MustCompile(`!?\[([^\[\]]*)\]\([^()]*\)`)
	answerMarkup = regexp.MustCompile(`</?[a-zA-Z!][^<>]*>`)
	answerSigns  = strings.NewReplacer("`", "", "**", "", "__", "", "<", "", ">", "", "](", "] (")
)

// plainAnswer makes one line of plain text from what a model wrote: no links, no
// markup, nothing that a terminal or a browser acts on. The real names come back
// first, because those can hold such things too.
func plainAnswer(text string, most int, hidden *placeholders, people map[string]bool) string {
	text = readable(hidden.restore(text), 4*most)
	text = answerNamed.ReplaceAllString(text, "$1")
	text = answerLink.ReplaceAllString(text, "[link removed]")
	text = answerSigns.Replace(answerMarkup.ReplaceAllString(text, ""))
	text = answerLink.ReplaceAllString(text, "[link removed]") // one that the markup cut in two
	text = replace(domainName, text, func(s string) string {
		if isFileName(s) || people[strings.ToLower(s)] {
			return s
		}
		dot := strings.LastIndexByte(s, '.')
		return s[:dot] + "[.]" + s[dot+1:]
	})
	return cutText(strings.TrimLeft(text, "#>-*= "), most)
}
