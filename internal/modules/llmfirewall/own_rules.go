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
	ownMatchesMax  = 200
)

type ownRule struct {
	name      string
	words     *regexp.Regexp // needs a look at the letters before and behind it
	patterns  []*regexp.Regexp
	except    *regexp.Regexp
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
		case rule.topic != "" && rule.action != actionObserve:
			return nil, fmt.Errorf("%s: a topic can only be observed, because the connected model answers later and can be wrong", path)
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

// find returns the places in the text that a rule forbids.
func (r *ownRule) find(text string) (found [][]int) {
	if r.words != nil {
		found = wholeWords(r.words, text)
	}
	for _, rx := range r.patterns {
		for _, at := range rx.FindAllStringIndex(text, ownMatchesMax) {
			if at[1] > at[0] {
				found = append(found, at)
			}
		}
	}
	if r.except != nil && len(found) > 0 {
		allowed := wholeWords(r.except, text)
		found = slices.DeleteFunc(found, func(at []int) bool {
			return slices.ContainsFunc(allowed, func(a []int) bool { return a[0] <= at[0] && at[1] <= a[1] })
		})
	}
	return found
}

// wholeWords leaves out a match inside a longer word. Thai, Chinese and some
// other languages write no blank between words, so there every match counts.
func wholeWords(rx *regexp.Regexp, text string) (found [][]int) {
	for from := 0; from < len(text) && len(found) < ownMatchesMax; {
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

func joined(a, b rune) bool {
	inWord := func(r rune) bool { return unicode.IsLetter(r) || unicode.IsDigit(r) || unicode.IsMark(r) }
	noBlanks := func(r rune) bool {
		return unicode.In(r, unicode.Thai, unicode.Lao, unicode.Khmer, unicode.Myanmar, unicode.Han, unicode.Hiragana, unicode.Katakana)
	}
	return inWord(a) && inWord(b) && !noBlanks(a) && !noBlanks(b)
}

// checkOwnRules looks for forbidden words in one text. The second result holds
// what has to be cut out. A word in disguise cannot be cut out, so there mask
// becomes block.
func (f *Firewall) checkOwnRules(event *core.SecurityEvent, text string, way reading) (result []Finding, cuts []edit) {
	plain := ""
	for i := range f.chat.own {
		rule := &f.chat.own[i]
		if rule.topic != "" || rule.direction != "both" && rule.direction != directionOf(event) || !rule.who.holds(event) {
			continue
		}
		action, found := rule.action, rule.find(text)
		if len(found) == 0 {
			if plain == "" {
				plain = undisguise(strings.Map(func(r rune) rune {
					if unicode.Is(unicode.Cf, r) { // letters that nobody sees
						return -1
					}
					return r
				}, text[:min(len(text), inputScanLimit)]))
			}
			if plain == text || len(rule.find(plain)) == 0 {
				continue
			}
			if action == actionMask {
				action = actionBlock
			}
		} else if action == actionMask {
			if way.fixed {
				action = actionBlock
			}
			for _, at := range found {
				cuts = append(cuts, edit{at[0], at[1], removedText})
			}
		}
		result = append(result, Finding{Group: groupOwnRules, Rule: rule.name, Action: action, severity: core.SeverityMedium, exact: true})
		if f.firstTime(toldMemory, "own rule", rule.name, directionOf(event), sessionKey(event), getStringDetail(event, "user_id"), getStringDetail(event, "app")) {
			f.raiseOwnRule(event, rule.name, false)
		}
	}
	return result, cuts
}

func directionOf(event *core.SecurityEvent) string {
	switch event.Type {
	case "llm_output", "llm_response", "completion":
		return "answer"
	}
	return "prompt"
}

func (f *Firewall) raiseOwnRule(event *core.SecurityEvent, rule string, topic bool) {
	where := map[string]string{"prompt": "A prompt", "answer": "An answer"}[directionOf(event)]
	kind, title, text := "llm_own_rule_matched", "Your Own Chat Rule Matched: "+rule, where+" holds a word or pattern of your rule "+strings.TrimSpace(rule)+"."
	if topic {
		seen := *event
		seen.ObservationOnly = true // the answer of a model may not lead to a block
		event = &seen
		kind, title = "llm_topic_suspected", "Unwanted Topic Suspected: "+rule
		text = where + " seems to be about the topic of your rule " + rule + ". The AI model that you connected said so, and it can be wrong. 1-SEC does not block anything because of this answer."
	}
	derived := core.NewDerivedEvent(event, ModuleName, kind, core.SeverityMedium, title)
	derived.SourceIP = event.SourceIP
	derived.Details["original_event_id"] = event.ID
	derived.Details["rule"], derived.Details["direction"] = rule, directionOf(event)
	for _, name := range []string{"session_id", "user_id", "app", "team"} {
		if value := getStringDetail(event, name); value != "" {
			derived.Details[name] = value
		}
	}
	alert := core.NewAlert(derived, title, text+" This alert does not repeat the text.")
	alert.Mitigations = []string{"Look at the conversation in your application", "Change the rule if this text was fine"}
	if topic {
		alert.Metadata["assessment_basis"] = "connected_model_only"
		alert.Metadata["second_opinion_route"] = f.second.reviewer.Route()
	}
	if f.pipeline != nil {
		f.pipeline.Process(alert)
	}
}

// askTopics asks the connected model whether a text is about a topic that
// somebody does not want. Like the second opinion it never waits.
func (f *Firewall) askTopics(event *core.SecurityEvent, text string) {
	var names, topics []string
	for i := range f.chat.own {
		rule := &f.chat.own[i]
		if rule.topic != "" && (rule.direction == "both" || rule.direction == directionOf(event)) && rule.who.holds(event) {
			names, topics = append(names, rule.name), append(topics, rule.topic)
		}
	}
	for len(topics) > 0 {
		n := min(len(topics), aiengine.QuestionTopics)
		size := 0
		for _, topic := range topics[:n] {
			size += len(topic)
		}
		part, asked, about := middlePart(text, aiengine.MessageReviewLetters-size), topics[:n], names[:n]
		f.askModel(event, modelQuestion{
			key: hashOf(append([]string{"topic", part}, asked...)...),
			ask: func(r *aiengine.MessageReviewer) (string, string) {
				number, reason := r.Topic(f.ctx, part, asked)
				if number == 0 {
					return "", reason
				}
				return about[number-1], reason
			},
			tell: func(event *core.SecurityEvent, rule string) {
				if f.firstTime(toldMemory, "topic", rule, directionOf(event), sessionKey(event), getStringDetail(event, "user_id"), getStringDetail(event, "app")) {
					f.raiseOwnRule(event, rule, true)
				}
			},
		})
		names, topics = names[n:], topics[n:]
	}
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
