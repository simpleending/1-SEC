package core

import (
	"fmt"
	"regexp"
	"strings"
	"testing"
)

// Compare the public operations to Go's regexp implementation on the same
// text on both sides of each cache boundary. Include positive matches,
// absent terms, case folding, and whitespace across word boundaries.
func TestRuleTextCacheParity(t *testing.T) {
	var patterns []*regexp.Regexp
	for _, expr := range []string{
		"Notebook", "notebook", "Planner", "Book Club", "Book  Club",
		"東京", "café", "(?i)café", "(?i)sketch", "(?i)book (club|fair)",
		"^Catalog", "End$", "Book[ ]+Club", "Club\tmeeting", "Calendar|Notebook",
	} {
		patterns = append(patterns, regexp.MustCompile(expr))
	}
	const phrase = " Notebook Book Club\tmeeting Café 東京 ſKetch End"
	for _, n := range []int{0, 1, 32, 127, 128, 129, 255, 256, 257, 512, 2047, 2048, 2049, 8192} {
		raw := strings.Repeat("a", n)
		if n >= len("Catalog ")+len(phrase) {
			raw = "Catalog " + strings.Repeat("a", n-len("Catalog ")-len(phrase)) + phrase
		}
		text := NewRuleText(raw)
		for pass := range 2 {
			for _, re := range patterns {
				if got, want := text.Match(re), re.MatchString(raw); got != want {
					t.Fatalf("len %d pass %d %q Match = %v, want %v", n, pass, re, got, want)
				}
				if got, want := text.Find(re), re.FindString(raw); got != want {
					t.Fatalf("len %d pass %d %q Find = %q, want %q", n, pass, re, got, want)
				}
			}
		}
	}
}

func TestRuleTextWordCacheSize(t *testing.T) {
	short := NewRuleText("catalogue" + strings.Repeat(".", 256-len("catalogue")))
	medium := NewRuleText(short.text + ".")
	long := NewRuleText(strings.Repeat("catalogue ", 300))
	for range 2 {
		for _, s := range []string{"catalogue", "planner", "catalogue catalogue"} {
			for _, text := range []RuleText{short, medium, long} {
				if text.has(s) != strings.Contains(text.folded, s) {
					t.Fatalf("unexpected lookup for %q in %d bytes", s, len(text.text))
				}
			}
		}
	}
	if short.known != nil || len(medium.known) != 3 || len(long.known) != 3 {
		t.Fatal("only fields over 256 bytes should retain these word lookups")
	}
}

func BenchmarkRuleTextFieldLookups(b *testing.B) {
	words := []string{
		"note", "book", "room", "meeting", "tea", "calendar", "pencil", "café",
		"weekly", "stationery", "mail", "order", "shelf", "report", "pen", "paper",
		"coffee", "studio", "record", "index", "series", "guide", "green", "magazine",
	}
	const phrase = "notebook shelf "
	for _, n := range []int{32, 128, 256, 257, 2048, 4096} {
		b.Run(fmt.Sprint(n), func(b *testing.B) {
			field := strings.Repeat(phrase, n/len(phrase)+1)[:n]
			b.ReportAllocs()
			for b.Loop() {
				text := NewRuleText(field)
				for range 2 {
					for _, word := range words {
						text.has(word)
					}
				}
			}
		})
	}
}
