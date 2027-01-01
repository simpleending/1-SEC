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

// foldText writes every form of a letter in one way. Some letters have two
// small forms, such as the Greek sigma.
func foldText(text string) string {
	text = strings.ToLower(text)
	if strings.ContainsFunc(text, func(r rune) bool { return r > unicode.MaxASCII && otherForms[r] != 0 }) {
		text = strings.Map(func(r rune) rune {
			if same := otherForms[r]; same != 0 {
				return same
			}
			return r
		}, text)
	}
	return text
}

// otherForms leads from a small letter to the first one that patterns take for
// the same.
var otherForms = func() map[rune]rune {
	forms := map[rune]rune{}
	for r := rune(unicode.MaxASCII + 1); r <= 0x1FFFF; r++ {
		first := unicode.ToLower(r)
		for other := unicode.SimpleFold(r); other != r; other = unicode.SimpleFold(other) {
			first = min(first, unicode.ToLower(other))
		}
		if small := unicode.ToLower(r); small != first {
			forms[small] = first
		}
	}
	return forms
}()

var neededWords sync.Map // *regexp.Regexp -> *need

// need says which words a match must contain: one word, all of the parts, or
// one of them.
type need struct {
	word   string
	parts  []*need
	anyOne bool
}

// mayMatch reports false only when the pattern cannot match, because words that
// every match contains are missing. Looking for words costs a small part of
// running the pattern, and most patterns do not match most texts.
func (t RuleText) mayMatch(re *regexp.Regexp) bool {
	known, ok := neededWords.Load(re)
	if !ok {
		var n *need
		if tree, err := syntax.Parse(re.String(), syntax.Perl); err == nil {
			n = needed(tree)
		}
		known, _ = neededWords.LoadOrStore(re, n)
	}
	return t.holds(known.(*need))
}

func (t RuleText) holds(n *need) bool {
	switch {
	case n == nil:
		return true
	case n.word != "":
		return t.has(n.word)
	case n.anyOne:
		return slices.ContainsFunc(n.parts, t.holds)
	}
	return !slices.ContainsFunc(n.parts, func(part *need) bool { return !t.holds(part) })
}

// needed returns nil where a match can do without any word.
func needed(re *syntax.Regexp) *need {
	switch re.Op {
	case syntax.OpLiteral:
		if word := foldText(string(re.Rune)); word != "" {
			return &need{word: word}
		}
	case syntax.OpCapture, syntax.OpPlus:
		return needed(re.Sub[0])
	case syntax.OpRepeat:
		if re.Min > 0 {
			return needed(re.Sub[0])
		}
	case syntax.OpConcat:
		all := &need{}
		for _, sub := range re.Sub {
			if part := needed(sub); part != nil {
				all.parts = append(all.parts, part)
			}
		}
		// The rarest first: it rules out most texts alone.
		slices.SortStableFunc(all.parts, func(a, b *need) int { return min(b.shortest(), 5) - min(a.shortest(), 5) })
		if len(all.parts) > 0 {
			return all
		}
	case syntax.OpAlternate:
		one := &need{anyOne: true}
		for _, sub := range re.Sub {
			part := needed(sub)
			if part == nil {
				return nil
			}
			one.parts = append(one.parts, part)
		}
		return one
	}
	return nil
}

// shortest is the length of the word that is most likely to be there.
func (n *need) shortest() int {
	if n.word != "" {
		return len(n.word)
	}
	length := n.parts[0].shortest()
	for _, part := range n.parts[1:] {
		if n.anyOne {
			length = min(length, part.shortest())
		} else {
			length = max(length, part.shortest())
		}
	}
	return length
}
