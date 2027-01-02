package llmfirewall

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/1sec-project/1sec/internal/modules/aiengine"
)

// Words, patterns and topics that the owner does not want in a chat.

const (
	groupOwnRules = "own_rules" // each rule names its action itself
	removedText   = "[REMOVED]"

	ownRulesMax    = 100
	ownWordsMax    = 500
	ownPatternsMax = 50
	ownTopicsMax   = 20
	ownCutsMax     = 10000 // places that are cut out of one text
)

type ownRule struct {
	name      string
	words     *regexp.Regexp // needs a look at the letters before and behind it
	patterns  []*regexp.Regexp
	except    *regexp.Regexp
	phrases   []string // words and exceptions as they were written
	topic     string
	direction string // prompt, answer or both
	action    string
	who       audience
}

// audience limits a rule to some apps, teams or keys. Empty lists mean all.
type audience struct{ apps, teams, keys []string }

func (b block) audience() (a audience, err error) {
	for name, list := range map[string]*[]string{"apps": &a.apps, "teams": &a.teams, "keys": &a.keys} {
		if *list, err = b.list(name, 200, checkIDLetters); err != nil {
			return a, err
		}
	}
	return a, nil
}

func (a audience) holds(event *core.SecurityEvent) bool {
	for name, list := range map[string][]string{"app": a.apps, "team": a.teams, "key_name": a.keys} {
		if len(list) > 0 && !slices.Contains(list, getStringDetail(event, name)) {
			return false
		}
	}
	return true
}

func readOwnRules(raw any) (rules []ownRule, err error) {
	if raw == nil {
		return nil, nil
	}
	items, ok := raw.([]any)
	if !ok || len(items) > ownRulesMax {
		return nil, fmt.Errorf("own_rules must be a list of at most %d rules", ownRulesMax)
	}
	names, topics := map[string]bool{}, 0
	for i, item := range items {
		path := fmt.Sprintf("own_rules[%d]", i+1)
		b, err := settingsBlock(path, item, "name", "words", "patterns", "except", "topic", "direction", "action", "apps", "teams", "keys")
		if err != nil {
			return nil, err
		}
		rule := ownRule{}
		if rule.name, err = b.text("name", 80); err != nil || rule.name == "" {
			return nil, fmt.Errorf("%s needs a name of at most 80 bytes", path)
		}
		if names[rule.name] || strings.ContainsFunc(rule.name, unicode.IsControl) {
			return nil, fmt.Errorf("%s.name must be a name of its own", path)
		}
		names[rule.name] = true
		if rule.topic, err = b.text("topic", 200); err != nil {
			return nil, err
		}
		if rule.direction, err = b.oneOf("direction", "both", "prompt", "answer", "both"); err != nil {
			return nil, err
		}
		if rule.action, err = b.oneOf("action", actionObserve, actionObserve, actionMask, actionBlock); err != nil {
			return nil, err
		}
		if rule.who, err = b.audience(); err != nil {
			return nil, err
		}
		words, err := b.list("words", ownWordsMax, 200)
		if err != nil {
			return nil, err
		}
		except, err := b.list("except", ownWordsMax, 200)
		if err != nil {
			return nil, err
		}
		rule.phrases = append(slices.Clone(words), except...)
		if rule.words, err = anyOfWords(words); err == nil {
			rule.except, err = anyOfWords(except)
		}
		if err != nil {
			return nil, fmt.Errorf("%s: the words cannot be used", path)
		}
		patterns, err := b.list("patterns", ownPatternsMax, 1000)
		if err != nil {
			return nil, err
		}
		for _, pattern := range patterns {
			rx, err := regexp.Compile(pattern)
			if err != nil {
				return nil, fmt.Errorf("%s.patterns: %w", path, err)
			}
			if rx.MatchString("") {
				return nil, fmt.Errorf("%s.patterns: %q fits every text", path, truncate(pattern, 60))
			}
			rule.patterns = append(rule.patterns, rx)
		}
		switch {
		case rule.topic == "" && rule.words == nil && len(rule.patterns) == 0:
			return nil, fmt.Errorf("%s needs words, patterns or a topic", path)
		case rule.topic != "" && (rule.words != nil || len(rule.patterns) > 0 || rule.except != nil):
			return nil, fmt.Errorf("%s: put the topic in a rule of its own, without words, patterns and except", path)
		case rule.topic != "" && rule.action == actionMask:
			return nil, fmt.Errorf("%s: a topic cannot be masked, only observed or blocked", path)
		case rule.topic != "":
			topics++
		}
		rules = append(rules, rule)
	}
	if topics > ownTopicsMax {
		return nil, fmt.Errorf("own_rules can hold at most %d topics", ownTopicsMax)
	}
	return rules, nil
}

// anyOfWords puts all words in one pattern. A blank stands for any white space.
func anyOfWords(words []string) (*regexp.Regexp, error) {
	if len(words) == 0 {
		return nil, nil
	}
	parts := make([]string, 0, len(words))
	for _, word := range words {
		fields := strings.Fields(word)
		for i := range fields {
			fields[i] = regexp.QuoteMeta(fields[i])
		}
		parts = append(parts, strings.Join(fields, `\s+`))
	}
	slices.SortFunc(parts, func(a, b string) int { return len(b) - len(a) }) // the longest counts
	rx, err := regexp.Compile(`(?i)(?:` + strings.Join(parts, "|") + `)`)
	if err == nil && rx.MatchString("") {
		err = errors.New("fits every text")
	}
	return rx, err
}

// find returns every place in the text that a rule forbids.
func (r *ownRule) find(text string) (found [][]int) {
	var allowed [][]int
	add := func(places [][]int) {
		if len(places) > 0 && r.except != nil && allowed == nil {
			allowed = wholeWords(r.except, text)
		}
		at := 0 // both lists are in the order of the text
		for _, place := range places {
			for at < len(allowed) && allowed[at][1] < place[1] {
				at++
			}
			if place[1] > place[0] && (at == len(allowed) || allowed[at][0] > place[0]) {
				found = append(found, place)
			}
		}
	}
	if r.words != nil {
		add(wholeWords(r.words, text))
	}
	for _, rx := range r.patterns {
		add(rx.FindAllStringIndex(text, -1))
	}
	return found
}

// wholeWords leaves out a match inside a longer word. Thai, Chinese and some
// other languages write no blank between words, so there every match counts.
func wholeWords(rx *regexp.Regexp, text string) (found [][]int) {
	for from := 0; from < len(text); {
		at := rx.FindStringIndex(text[from:])
		if at == nil {
			break
		}
		begin, end := from+at[0], from+at[1]
		before, _ := utf8.DecodeLastRuneInString(text[:begin])
		first, size := utf8.DecodeRuneInString(text[begin:])
		last, _ := utf8.DecodeLastRuneInString(text[:end])
		after, _ := utf8.DecodeRuneInString(text[end:])
		if joined(before, first) || joined(last, after) {
			from = begin + size
			continue
		}
		found = append(found, []int{begin, end})
		from = end
	}
	return found
}

// noBlanks is true for the letters of languages that write words without blanks.
func noBlanks(r rune) bool {
	return unicode.In(r, unicode.Thai, unicode.Lao, unicode.Khmer, unicode.Myanmar, unicode.Han, unicode.Hiragana, unicode.Katakana)
}

func joined(a, b rune) bool {
	inWord := func(r rune) bool { return unicode.IsLetter(r) || unicode.IsDigit(r) || unicode.IsMark(r) }
	return inWord(a) && inWord(b) && !noBlanks(a) && !noBlanks(b)
}

// ownResult is what the own rules say about one text. It holds no words.
type ownResult struct {
	findings []Finding
	cuts     []edit // what has to be cut out
}

// checkOwnRules looks for forbidden words in one text.
func (f *Firewall) checkOwnRules(event *core.SecurityEvent, text string, way reading) ([]Finding, []edit) {
	if len(f.chat.own) == 0 {
		return nil, nil
	}
	key := hashOf("own rules", fmt.Sprint(directionOf(event), way.fixed), getStringDetail(event, "app"), getStringDetail(event, "team"), getStringDetail(event, "key_name"), text)
	result, known := f.checks.own.Get(key)
	if !known {
		result = f.readOwn(event, text, way)
		if len(result.cuts) <= 50 && !way.over() {
			f.checks.own.Add(key, result)
		}
	}
	for _, finding := range result.findings {
		if f.firstTime(toldMemory, "own rule", finding.Rule, directionOf(event), sessionKey(event), getStringDetail(event, "user_id"), getStringDetail(event, "app")) {
			f.raiseOwnRule(event, finding.Rule)
		}
	}
	return result.findings, result.cuts
}

func (f *Firewall) readOwn(event *core.SecurityEvent, text string, way reading) (result ownResult) {
	type match struct {
		rule   *ownRule
		action string
		places int
	}
	var matches []match
	for i := range f.chat.own {
		rule := &f.chat.own[i]
		if way.over() {
			break
		}
		if rule.topic != "" || rule.direction != "both" && rule.direction != directionOf(event) || !rule.who.holds(event) {
			continue
		}
		found := rule.find(text)
		m := match{rule, "", len(found)}
		if len(found) > 0 {
			m.action = rule.action
		}
		if m.action == actionMask && (way.fixed || len(found) > ownCutsMax) {
			m.action = actionBlock // it cannot be cut out
		}
		if m.action == actionMask {
			for _, at := range found {
				result.cuts = append(result.cuts, edit{at[0], at[1], removedText})
			}
		}
		matches = append(matches, m)
	}
	// A word in disguise cannot be cut out, so there mask becomes block. It can
	// stand next to the same word in plain letters.
	plain := undisguiseAll(text)
	rest, plainRest := "", ""
	if len(result.cuts) > 0 {
		rest = apply(text, slices.Clone(result.cuts))
		plainRest = undisguiseAll(rest)
	}
	for i := range matches {
		m := &matches[i]
		if way.over() {
			break
		}
		if plain != text && (m.places == 0 || m.action == actionMask) {
			hidden := len(m.rule.find(plain)) > m.places
			if !hidden && m.action == actionMask && plainRest != rest {
				hidden = len(m.rule.find(plainRest)) > len(m.rule.find(rest))
			}
			if hidden {
				if m.action = m.rule.action; m.action == actionMask {
					m.action = actionBlock
				}
			}
		}
		if m.action != "" {
			result.findings = append(result.findings, Finding{Group: groupOwnRules, Rule: m.rule.name, Action: m.action, severity: core.SeverityMedium, exact: true})
		}
	}
	return result
}

// undisguiseAll also removes the letters that nobody sees.
func undisguiseAll(text string) string {
	return undisguise(strings.Map(func(r rune) rune {
		if unicode.Is(unicode.Cf, r) {
			return -1
		}
		return r
	}, text))
}

func directionOf(event *core.SecurityEvent) string {
	switch event.Type {
	case "llm_output", "llm_response", "completion":
		return "answer"
	}
	return "prompt"
}

func (f *Firewall) raiseOwnRule(event *core.SecurityEvent, rule string) {
	title := "Your Own Chat Rule Matched: " + rule
	derived := core.NewDerivedEvent(event, ModuleName, "llm_own_rule_matched", core.SeverityMedium, title)
	derived.SourceIP = event.SourceIP
	derived.Details["original_event_id"] = event.ID
	derived.Details["rule"], derived.Details["direction"] = rule, directionOf(event)
	for _, name := range []string{"session_id", "user_id", "app", "team"} {
		if value := getStringDetail(event, name); value != "" {
			derived.Details[name] = value
		}
	}
	alert := core.NewAlert(derived, title, map[string]string{"prompt": "A prompt", "answer": "An answer"}[directionOf(event)]+
		" holds a word or pattern of your rule "+rule+". This alert does not repeat the text.")
	alert.Mitigations = []string{"Look at the conversation in your application", "Change the rule if this text was fine"}
	if f.pipeline != nil {
		f.pipeline.Process(alert)
	}
}

// topicQuestions asks the connected model whether a text is about a topic that
// somebody does not want: the topics that block, or the others.
func (f *Firewall) topicQuestions(event *core.SecurityEvent, text string, blocks bool) (questions []modelQuestion) {
	var names, topics []string
	for i := range f.chat.own {
		rule := &f.chat.own[i]
		if rule.topic != "" && (rule.action == actionBlock) == blocks && (rule.direction == "both" || rule.direction == directionOf(event)) && rule.who.holds(event) {
			names, topics = append(names, rule.name), append(topics, rule.topic)
		}
	}
	for len(topics) > 0 {
		n := min(len(topics), aiengine.QuestionTopics)
		size := 0
		for _, topic := range topics[:n] {
			size += len(topic)
		}
		asked, about := topics[:n], names[:n]
		questions = append(questions, modelQuestion{
			key: hashOf(append([]string{"topic", text}, slices.Concat(asked, about)...)...),
			ask: func(r *aiengine.MessageReviewer) (string, string) {
				number, reason := r.Topic(f.ctx, middlePart(text, aiengine.MessageReviewLetters-size), asked)
				if number == 0 {
					return "", reason
				}
				return about[number-1], reason
			},
			findings: func(rule string) []Finding {
				return []Finding{{Group: groupOwnRules, Rule: rule, Action: actionBlock, severity: core.SeverityMedium, exact: true}}
			},
			tell: func(event *core.SecurityEvent, rule string, refused bool) {
				if f.firstTime(toldMemory, "topic", rule, fmt.Sprint(refused), directionOf(event), sessionKey(event), getStringDetail(event, "user_id"), getStringDetail(event, "app")) {
					f.raiseModelAnswer(event, "llm_topic_suspected", "Unwanted Topic Suspected: "+rule,
						map[string]string{"prompt": "A prompt", "answer": "An answer"}[directionOf(event)]+" seems to be about the topic of your rule "+rule+".", refused, map[string]any{"rule": rule})
				}
			},
		})
		names, topics = names[n:], topics[n:]
	}
	return questions
}

// middlePart masks a text and keeps its beginning and end, where people say
// what they want.
func middlePart(text string, most int) string {
	text, _ = maskAround(strings.ToValidUTF8(text[:min(len(text), 32<<10)], " "), "")
	text = strings.TrimSpace(text)
	if len(text) <= most {
		return text
	}
	const gap = " ... "
	half := (most - len(gap)) / 2
	return strings.ToValidUTF8(text[:half], "") + gap + strings.ToValidUTF8(text[len(text)-half:], "")
}
