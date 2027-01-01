package llmfirewall

import (
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/1sec-project/1sec/internal/core"
)

// A streamed answer is checked again and again while it grows. What was passed
// on cannot be taken back, so the end of a part has to wait while the next part
// can still turn it into something that is masked.

const (
	longestHeld    = 4 << 10 // one word: a token or an address
	longestKeyHeld = 8 << 10 // a private key without its last line
	longestPhrase  = 220     // own words of several parts
)

var (
	// Groups of a card number, phone number or IBAN with blanks between them.
	openGroups = regexp.MustCompile(`(?:(?:[A-Z]{2,4}|[A-Z0-9()+./-]{0,20}\d[A-Z0-9()+./-]{0,20})[ \x{a0}]{1,2}){1,12}$`)
	// The first line of a private key, and a name whose value follows.
	openKey = regexp.MustCompile(`(?:-----BEGIN[A-Z0-9\s]{0,60}-{0,5}|PuTTY-User-Key-File-[^\n]{0,100}|(?i:"type"\s*:\s*))$`)
)

// heldBack counts the letters at the end of a growing text, as it is passed on
// after the edits, that have to wait for the next part.
func (f *Firewall) heldBack(text string, found []core.SensitiveMatch, edits []edit) int {
	from := lastWord(text)
	tail := max(0, from-300)
	if at := openGroups.FindStringIndex(text[tail:from]); at != nil {
		from = tail + at[0]
	}
	tail = max(0, len(text)-300)
	if at := openKey.FindStringIndex(text[tail:]); at != nil {
		from = min(from, tail+at[0])
	}
	from = min(from, f.openPhrase(text), core.UnsettledFrom(text, func(k *core.SensitiveKind) bool { return f.wanted(k) && f.chat.actionFor(k) == actionMask }))
	for _, m := range found {
		if m.Kind.Name == "private_key" && len(text)-m.Begin < longestKeyHeld && !strings.Contains(text[m.Begin:m.End], "-----END") && !strings.Contains(text[m.Begin:m.End], "Private-MAC") {
			from = min(from, m.Begin)
		}
	}
	for moved := true; moved; { // what is replaced waits as a whole
		moved = false
		for _, e := range edits {
			if e.begin < from && from < e.end {
				from, moved = e.begin, true
			}
		}
	}
	var rest []edit
	for _, e := range edits {
		if e.begin >= from {
			rest = append(rest, edit{e.begin - from, e.end - from, e.text})
		}
	}
	return utf8.RuneCountInString(apply(text[from:], rest))
}

// lastWord is the place after the last blank. Thai, Chinese and some other
// languages have none between words, so there a word ends with every letter.
func lastWord(text string) int {
	from := len(text)
	for from > 0 && len(text)-from < longestHeld {
		r, size := utf8.DecodeLastRuneInString(text[:from])
		if unicode.IsSpace(r) || noBlanks(r) || r > 0x2E80 && unicode.IsPunct(r) {
			break
		}
		from -= size
	}
	return from
}

// openPhrase finds the beginning of an own word, or of an exception, at the end
// of the text.
func (f *Firewall) openPhrase(text string) int {
	if len(f.chat.phrases) == 0 {
		return len(text)
	}
	from := max(0, len(text)-longestPhrase)
	for from < len(text) && !utf8.RuneStart(text[from]) {
		from++
	}
	for i, r := range text[from:] {
		if unicode.IsSpace(r) {
			continue
		}
		begin := plainPhrase(text[from+i:])
		if at, _ := slices.BinarySearch(f.chat.phrases, begin); at < len(f.chat.phrases) && strings.HasPrefix(f.chat.phrases[at], begin) {
			return from + i
		}
	}
	return len(text)
}

// plainPhrase writes small letters with one blank for any white space.
func plainPhrase(text string) string {
	words := strings.Join(strings.Fields(strings.ToLower(text)), " ")
	if last, _ := utf8.DecodeLastRuneInString(text); words != "" && unicode.IsSpace(last) {
		words += " "
	}
	return words
}

// growingPhrases are the words that a masked answer can end in the middle of.
func growingPhrases(rules []ownRule) (phrases []string) {
	for i := range rules {
		if rules[i].action == actionMask && rules[i].direction != "prompt" {
			for _, phrase := range rules[i].phrases {
				phrases = append(phrases, plainPhrase(strings.TrimSpace(phrase)))
			}
		}
	}
	slices.Sort(phrases)
	return slices.Compact(phrases)
}
