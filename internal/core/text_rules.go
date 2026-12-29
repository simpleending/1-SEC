package core

import (
	"regexp"
	"regexp/syntax"
	"slices"
	"strings"
	"sync"
	"unicode"
)

// How much of one text the rules read. Every event waits for the one before it,
// so a single huge form or mail must not hold up the others.
const (
	LongText  = 256 << 10 // forms and files
	ShortText = 64 << 10  // commands and mails, which are rarely longer than a page
)

// ScanText returns the text itself, or the start and the end of a very long one.
func ScanText(text string, limit int) (part string, cut bool) {
	if len(text) <= limit {
		return text, false
	}
	tail := limit / 4
	return strings.ToValidUTF8(text[:limit-tail], "") + "\n" + strings.ToValidUTF8(text[len(text)-tail:], ""), true
}

// RuleText is a text that many patterns are tried on. One goroutine uses it.
type RuleText struct {
	text, folded string
	different    string          // every word of the text once, or "" for a short text
	known        map[string]bool // words that were looked up already
}

func NewRuleText(text string) RuleText {
	t := RuleText{text: text, folded: foldText(text)}
	// On short fields, searching again costs less than growing a map of
	// mostly distinct lookup terms. Keep the cache for longer text.
	if len(text) > 256 {
		t.known = make(map[string]bool)
	}
	if len(text) > 2<<10 {
		t.different = differentWords(t.folded)
	}
	return t
}

func (t RuleText) Match(re *regexp.Regexp) bool {
	return t.mayMatch(re) && re.MatchString(t.text)
}

func (t RuleText) Find(re *regexp.Regexp) string {
	if !t.mayMatch(re) {
		return ""
	}
	return re.FindString(t.text)
}

// differentWords drops repeated words. People repeat most of their words, so
// looking for a missing one gets several times faster.
func differentWords(folded string) string {
	seen := map[string]bool{}
	var list strings.Builder
	for word := range strings.FieldsSeq(folded) {
		if !seen[word] {
			seen[word] = true
			list.WriteString(word)
			list.WriteByte(' ')
		}
	}
	return list.String()
}

func (t RuleText) has(word string) bool {
	if t.known == nil {
		return strings.Contains(t.folded, word)
	}
	found, ok := t.known[word]
	if !ok {
		if t.different != "" && !strings.ContainsFunc(word, unicode.IsSpace) {
			found = strings.Contains(t.different, word)
		} else {
			found = strings.Contains(t.folded, word)
		}
		t.known[word] = found
	}
	return found
}

func foldText(text string) string {
	if strings.ContainsAny(text, "\u017f\u212a") { // the two letters that match s and k
		text = strings.NewReplacer("\u017f", "s", "\u212a", "k").Replace(text)
	}
	return strings.ToLower(text)
}

var neededWords sync.Map // *regexp.Regexp -> [][]string

// mayMatch reports false only when the pattern cannot match, because words that
// every match contains are missing. Looking for words costs a small part of
// running the pattern, and most patterns do not match most texts.
func (t RuleText) mayMatch(re *regexp.Regexp) bool {
	known, ok := neededWords.Load(re)
	if !ok {
		var groups [][]string
		if tree, err := syntax.Parse(re.String(), syntax.Perl); err == nil {
			groups = allNeeded(tree)
		}
		known, _ = neededWords.LoadOrStore(re, groups)
	}
	for _, group := range known.([][]string) {
		if !slices.ContainsFunc(group, t.has) {
			return false
		}
	}
	return true
}

// allNeeded returns lists of words. Every match contains a word of each list.
func allNeeded(re *syntax.Regexp) (groups [][]string) {
	switch re.Op {
	case syntax.OpConcat:
		for _, sub := range re.Sub {
			groups = append(groups, allNeeded(sub)...)
		}
		// The rarest list first: it rules out most texts alone.
		slices.SortStableFunc(groups, func(a, b []string) int {
			if rarer(a, b) {
				return -1
			}
			if rarer(b, a) {
				return 1
			}
			return 0
		})
	case syntax.OpCapture, syntax.OpPlus:
		return allNeeded(re.Sub[0])
	case syntax.OpRepeat:
		if re.Min > 0 {
			return allNeeded(re.Sub[0])
		}
	default:
		if words := needed(re); words != nil {
			return [][]string{words}
		}
	}
	return groups
}

// needed returns words of which every match contains at least one, or nil.
func needed(re *syntax.Regexp) []string {
	switch re.Op {
	case syntax.OpLiteral:
		word := foldText(string(re.Rune))
		if word == "" || strings.ContainsFunc(word, manySmallForms) {
			return nil
		}
		return []string{word}
	case syntax.OpCapture, syntax.OpPlus:
		return needed(re.Sub[0])
	case syntax.OpRepeat:
		if re.Min > 0 {
			return needed(re.Sub[0])
		}
	case syntax.OpConcat:
		var best []string
		for _, sub := range re.Sub {
			if words := needed(sub); rarer(words, best) {
				best = words
			}
		}
		return best
	case syntax.OpAlternate:
		var all []string
		for _, sub := range re.Sub {
			words := needed(sub)
			if words == nil {
				return nil
			}
			all = append(all, words...)
		}
		return all
	}
	return nil
}

// manySmallForms reports letters such as the Greek sigma, which a pattern treats
// as one letter although small letters are written in two ways.
func manySmallForms(r rune) bool {
	if r <= unicode.MaxASCII {
		return false // foldText took care of the forms of s and k
	}
	for other := unicode.SimpleFold(r); other != r; other = unicode.SimpleFold(other) {
		if unicode.ToLower(other) != unicode.ToLower(r) {
			return true
		}
	}
	return false
}

// rarer prefers long words, then short lists.
func rarer(a, b []string) bool {
	if a == nil || b == nil {
		return a != nil
	}
	if x, y := min(shortest(a), 5), min(shortest(b), 5); x != y {
		return x > y
	}
	return len(a) < len(b)
}

func shortest(words []string) int {
	n := len(words[0])
	for _, word := range words {
		n = min(n, len(word))
	}
	return n
}
