package exposure

import (
	"regexp"
	"strings"
)

// Maven order, from "Version Order Specification" in the POM reference. A word
// that is not known stands after the release, as Maven itself does it: guava
// 32.0.0-jre is later than 32.0.0.

var (
	mavenVersion = regexp.MustCompile(`^[0-9A-Za-z][0-9A-Za-z._+-]*$`)
	mavenRank    = map[string]int{"alpha": 1, "beta": 2, "milestone": 3, "rc": 4, "cr": 4, "snapshot": 5, "": 6, "ga": 6, "final": 6, "release": 6, "sp": 7}
)

const mavenOther = 8 // any other word comes after these, in the order of the alphabet

type mavenToken struct {
	dash  bool // the sign in front; a change between digits and letters is a dash
	value string
}

func (t mavenToken) null() bool {
	return numeric(t.value) && strings.Trim(t.value, "0") == "" || t.value == "" || t.value == "ga" || t.value == "final"
}

func mavenTokens(v string) (out []mavenToken) {
	v = strings.ToLower(v)
	digit := func(c byte) bool { return c >= '0' && c <= '9' }
	dash, start := false, 0
	push := func(end int, joined bool) {
		value := v[start:end]
		if value == "" {
			value = "0"
		}
		if joined { // "a1" is short for "alpha-1"
			switch value {
			case "a":
				value = "alpha"
			case "b":
				value = "beta"
			case "m":
				value = "milestone"
			}
		}
		out = append(out, mavenToken{dash, value})
	}
	for i := 0; i < len(v); i++ {
		switch c := v[i]; {
		case c == '.' || c == '-' || c == '_':
			push(i, false)
			dash, start = c != '.', i+1
		case i > start && digit(c) != digit(v[i-1]):
			push(i, digit(c))
			dash, start = true, i
		}
	}
	push(len(v), false)
	for i := len(out) - 1; i > 0; i-- {
		if out[i].null() && (i == len(out)-1 || out[i+1].dash) {
			out = append(out[:i], out[i+1:]...)
		}
	}
	return out
}

func compareMaven(a, b string) (int, error) {
	if !mavenVersion.MatchString(a) || !mavenVersion.MatchString(b) || !strings.ContainsAny(a, "0123456789") || !strings.ContainsAny(b, "0123456789") {
		return 0, errVersion
	}
	x, y := mavenTokens(a), mavenTokens(b)
	// A missing part is the empty value of the same kind as its counterpart.
	pad := func(t mavenToken) mavenToken {
		if numeric(t.value) {
			return mavenToken{t.dash, "0"}
		}
		return mavenToken{t.dash, ""}
	}
	for i := 0; i < len(x) || i < len(y); i++ {
		var p, q mavenToken
		switch {
		case i >= len(x):
			q = y[i]
			p = pad(q)
		case i >= len(y):
			p = x[i]
			q = pad(p)
		default:
			p, q = x[i], y[i]
		}
		if n := compareMavenToken(p, q); n != 0 {
			return n, nil
		}
	}
	return 0, nil
}

// A word comes before "-number", and that before ".number".
func compareMavenToken(a, b mavenToken) int {
	kind := func(t mavenToken) int {
		switch {
		case !numeric(t.value):
			return 0
		case t.dash:
			return 1
		}
		return 2
	}
	if n := kind(a) - kind(b); n != 0 {
		return sign(n)
	}
	if numeric(a.value) {
		return compareNumber(a.value, b.value)
	}
	rank := func(s string) int {
		if r := mavenRank[s]; r != 0 {
			return r
		}
		return mavenOther
	}
	if n := rank(a.value) - rank(b.value); n != 0 || rank(a.value) != mavenOther {
		return sign(n)
	}
	return strings.Compare(a.value, b.value)
}
