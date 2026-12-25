package core

import (
	"math/rand"
	"regexp"
	"strings"
	"testing"
)

func TestMayMatchNeverHidesAMatch(t *testing.T) {
	for _, c := range []struct{ pattern, text string }{
		{`(?i)union\s+(all\s+)?select`, "UNION all SeLeCt"},
		{`(?i)\b(delete|drop|truncate)\s+table\b`, "x; DROP TABLE users"},
		{`(?i)kiss`, "\u212ai\u017fs"},
		{`(?i)(a|b)+c?`, "B"},
		{`\d{3}-\d{4}`, "555-1234"},
		{`(foo)?bar`, "bar"},
		{`(foo){2}|baz{0,2}`, "ba"},
		{`(?i)σ`, "ς"},
		{`^$|x`, ""},
		{`(?i)[<]script`, "<SCRIPT"},
	} {
		re := regexp.MustCompile(c.pattern)
		if re.MatchString(c.text) && !NewRuleText(c.text).mayMatch(re) {
			t.Errorf("%s: a match in %q was skipped", c.pattern, c.text)
		}
	}
	if NewRuleText("an ordinary text").mayMatch(regexp.MustCompile(`(?i)union\s+select`)) {
		t.Error("a text without the words was not skipped")
	}
	if NewRuleText("an ordinary text").mayMatch(regexp.MustCompile(`(?i)口座|überweis|betalen`)) {
		t.Error("words from other languages were not used")
	}
	// Random small patterns against random texts.
	r := rand.New(rand.NewSource(1))
	parts := []string{"ab", "K", "s", "(?:a|bc)", "[ab]", ".", "(?:ab)?", "(?:s|k)+", "b{2}", "(?i:Ks)", `\s`, "(?:|a)", "σ", "é", "ß", "口座", "μ", "ǆ"}
	letters := []string{"a", "b", "c", "k", "K", "s", "S", " ", "\u017f", "\u212a", "σ", "ς", "Σ", "é", "É", "ß", "ẞ", "İ", "口座", "µ", "Μ", "ǅ", "Ǆ"}
	matched := 0
	for range 60000 {
		var p, x strings.Builder
		for range 1 + r.Intn(4) {
			p.WriteString(parts[r.Intn(len(parts))])
		}
		for range r.Intn(8) {
			x.WriteString(letters[r.Intn(len(letters))])
		}
		re := regexp.MustCompile([]string{"", "(?i)"}[r.Intn(2)] + p.String())
		if re.MatchString(x.String()) {
			matched++
			if !NewRuleText(x.String()).mayMatch(re) {
				t.Fatalf("%s: a match in %q was skipped", re, x.String())
			}
		}
	}
	if matched < 1000 {
		t.Fatalf("only %d matches were tried", matched)
	}
}

func TestScanTextKeepsStartAndEnd(t *testing.T) {
	if part, cut := ScanText("short", LongText); part != "short" || cut {
		t.Fatal("a short text changed")
	}
	part, cut := ScanText("first"+strings.Repeat("é", 1<<20)+"last", LongText)
	if !cut || len(part) > LongText+1 || !strings.HasPrefix(part, "first") || !strings.HasSuffix(part, "last") {
		t.Fatalf("%d bytes, cut %v", len(part), cut)
	}
}
