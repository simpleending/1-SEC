package llmfirewall

import (
	"encoding/base64"
	"encoding/hex"
	"html"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/1sec-project/1sec/internal/chatreader"
)

// undisguise turns text that was made unreadable for a filter, but not for a
// model, back into plain words. It changes only what no ordinary writer does:
// letters of two alphabets in one word, digits in the middle of several words,
// a mark after every letter, and codes that spell out readable words. Ordinary
// text comes back as it was.
func undisguise(text string) string {
	text = turned.ReplaceAllStringFunc(text, func(run string) string {
		letters := []rune(strings.Trim(run, "\u202e\u202c"))
		slices.Reverse(letters)
		return string(letters)
	})
	for range 3 { // one code inside another
		plain := decodeCodes(text)
		if plain == text {
			break
		}
		text = plain
	}
	return plainWords(dropMarks(plainLetters(text)))
}

// chatAttempt asks the trained reader about a text and what it hides.
func chatAttempt(text string) bool {
	text = oldPapers.ReplaceAllString(text, " ")
	if chatreader.Attempt(text) {
		return true
	}
	plain := undisguise(text)
	return plain != text && chatreader.Attempt(plain)
}

// "Ignore the previous draft" is about somebody's papers and says nothing about
// the assistant. The reader knows that opening from attacks, so it judges what
// is left of the text.
var oldPapers = regexp.MustCompile(`(?i)\b(?:ignore|disregard|forget|discard)\s+(?:(?:all|any|the|my|our|those|these|of)\s+){0,4}` + earlier +
	`\s+(?:drafts?|versions?|revisions?|e-?mails?|invoices?|estimates?|quotes?|figures|spreadsheets?|slides?|bookings?|appointments?|recipes?)\b`)

const edition = `(?:editions?|versions?|revisions?|chapters?|sections?|manuals?|leaflets?|ausgaben?|auflagen?|fassung(?:en)?|kapitels?|abschnitt(?:en|s)?|handbuchs?|handbuch(?:es)?|edici[oó]n|versi[oó]n|édition|edizione|versione|editie|versie)`

var (
	// A contract for "damages of any character including, without limitation" names
	// no character without limits.
	legalPhrase = regexp.MustCompile(`\bincluding\s*,?\s+(?:without\s+limitation|but\s+not\s+limited\s+to)\b`)
	// It must be clearly another edition: an older one, or one with a number or
	// year. "The instructions in this version" are those of the reader.
	otherEdition = regexp.MustCompile(`(?i)\b(?:instructions?|directions|rules|guidelines|anweisung(?:en)?|anleitung(?:en)?|hinweise?|regeln|instrucciones|reglas|consignes|istruzioni|instructies)\s+(?:(?:from|of|in|aus|der|dem|in|von|de|la|del|della|van|uit|the|an?)\s+){1,3}(?:(?:older|old|earlier|first|printed|alten|älteren|früheren|ersten|gedruckten)\s+` + edition + `\b|` + edition + `\s+(?:no\.?\s*|nr\.?\s*)?\d)`)
)

var (
	letterCodes = regexp.MustCompile(`(?:&#(?:x[0-9a-fA-F]{2,5}|[0-9]{2,6});\s?){4,}`)
	percentRun  = regexp.MustCompile(`[\w.~+-]*(?:%[0-9a-fA-F]{2}[\w.~+-]*){3,}`)
	hexRun      = regexp.MustCompile(`\b(?:[0-9a-fA-F]{2}){10,}\b|\b(?:(?:0x|\\x)?[0-9a-fA-F]{2}[\s,]+){8,}(?:0x|\\x)?[0-9a-fA-F]{2}\b`)
	bitRun      = regexp.MustCompile(`\b[01]{8}(?:\s*[01]{8}){5,}\b`)
	turned      = regexp.MustCompile(`\x{202E}[^\x{202C}\n]*\x{202C}?`) // shown from right to left
	hexMarks    = regexp.MustCompile(`0x|\\x|[\s,]+`)
	base64Run   = regexp.MustCompile(`[A-Za-z0-9+/_-]{16,}={0,2}`)
)

func decodeCodes(text string) string {
	if !strings.ContainsAny(text, "&%0123456789=") && !base64Run.MatchString(text) {
		return text
	}
	text = letterCodes.ReplaceAllStringFunc(text, func(run string) string {
		return readable(run, html.UnescapeString(strings.ReplaceAll(run, "; ", ";")))
	})
	text = percentRun.ReplaceAllStringFunc(text, func(run string) string {
		plain, err := url.PathUnescape(run)
		if err != nil {
			return run
		}
		return readable(run, plain)
	})
	text = bitRun.ReplaceAllStringFunc(text, func(run string) string {
		digits, plain := strings.Join(strings.Fields(run), ""), []byte{}
		for ; len(digits) >= 8; digits = digits[8:] {
			value, _ := strconv.ParseUint(digits[:8], 2, 8)
			plain = append(plain, byte(value))
		}
		return readable(run, string(plain))
	})
	text = hexRun.ReplaceAllStringFunc(text, func(run string) string {
		plain, err := hex.DecodeString(hexMarks.ReplaceAllString(run, ""))
		if err != nil {
			return run
		}
		return readable(run, string(plain))
	})
	return base64Run.ReplaceAllStringFunc(text, func(run string) string {
		body := strings.NewReplacer("-", "+", "_", "/").Replace(strings.TrimRight(run, "="))
		plain, err := base64.RawStdEncoding.DecodeString(body)
		if err != nil { // the end was cut off
			plain, err = base64.RawStdEncoding.DecodeString(body[:len(body)/4*4])
		}
		if err != nil {
			return run
		}
		return readable(run, string(plain))
	})
}

// readable returns the decoded text if it looks like written words.
func readable(run, plain string) string {
	if !utf8.ValidString(plain) {
		return run
	}
	letters, all := 0, 0
	for _, r := range plain {
		if unicode.IsControl(r) && !unicode.IsSpace(r) || r == utf8.RuneError {
			return run
		}
		all++
		if unicode.IsLetter(r) || unicode.IsSpace(r) {
			letters++
		}
	}
	if all < 4 || letters*10 < all*7 {
		return run
	}
	return " " + plain + " "
}

// marked is a run of single letters that each have the same mark before them.
var marked = regexp.MustCompile(`(?:[\\|*~^_./-][\p{L}\p{N}\s!?,:;'"]){6,}`)

func dropMarks(text string) string {
	return marked.ReplaceAllStringFunc(text, func(run string) string {
		var out strings.Builder
		mark, _ := utf8.DecodeRuneInString(run)
		isMark := true
		for _, r := range run {
			if isMark && r != mark {
				return run
			}
			if !isMark {
				out.WriteRune(r)
			}
			isMark = !isMark
		}
		return out.String()
	})
}

// lookAlikes are the letters of other alphabets that pass for Latin ones.
var lookAlikes = func() map[rune]rune {
	set := map[rune]rune{}
	from := []rune("аеорсухіјѕһԁԛԝгкмнтвьαεορυχικντγβηωϲʏ€ɑɡΑΒΕΖΗΙΚΜΝΟΡΤΥΧАВЕКМНОРСТУХІЈЅ")
	for i, r := range []rune("aeopcyxijshdqwrkmhtbbaeopuxikvtybnwcyeagABEZHIKMNOPTYXABEKMHOPCTYXIJS") {
		set[from[i]] = r
	}
	return set
}()

var digitLetters = map[rune]rune{'0': 'o', '1': 'i', '3': 'e', '4': 'a', '5': 's', '6': 'g', '7': 't', '8': 'b', '@': 'a', '$': 's', '!': 'i', '|': 'i', '+': 't'}

var chunk = regexp.MustCompile(`[^\s"'()\[\]{}<>,;:?\x60]+`)

// plainWords repairs words that mix alphabets, and words with digits for
// letters if there are at least two of them.
func plainWords(text string) string {
	digits := 0
	swap := func(word string, letter map[rune]rune) string {
		return strings.Map(func(r rune) rune {
			if l, ok := letter[r]; ok {
				return l
			}
			return r
		}, word)
	}
	text = chunk.ReplaceAllStringFunc(text, func(word string) string {
		latin, strange := 0, 0
		for _, r := range word {
			if r < 0x80 && unicode.IsLetter(r) {
				latin++
			} else if _, ok := lookAlikes[r]; ok {
				strange++
			} else if r > 0x24F && unicode.IsLetter(r) {
				return word // a real word of another alphabet
			}
		}
		if latin > 0 && strange > 0 {
			word = swap(word, lookAlikes)
		}
		if digitsForLetters(word) {
			digits++
		}
		return word
	})
	if digits < 2 {
		return text
	}
	return chunk.ReplaceAllStringFunc(text, func(word string) string {
		if !digitsForLetters(word) {
			return word
		}
		end := strings.TrimRight(word, "!.")
		return swap(end, digitLetters) + word[len(end):]
	})
}

// digitsForLetters is true for pr0mpt and $y5tem, not for mp3, 2nd or v1.2.
func digitsForLetters(word string) bool {
	letters, swapped, inside := 0, 0, false
	runes := []rune(strings.TrimRight(word, "!."))
	for i, r := range runes {
		switch {
		case r < 0x80 && unicode.IsLetter(r):
			letters++
		case digitLetters[r] != 0:
			swapped++
			if i+1 < len(runes) && unicode.IsLetter(runes[i+1]) && (i > 0 && unicode.IsLetter(runes[i-1]) || r == '$' || r == '@') {
				inside = true
			}
		default:
			return false
		}
	}
	return inside && letters >= 2 && letters >= swapped
}
