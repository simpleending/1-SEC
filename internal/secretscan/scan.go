// Package secretscan looks for passwords and keys in files and in the history
// of a Git project. A secret that it finds is never printed, kept or sent, and
// never tried out. Results name the kind, the place and a short fingerprint.
package secretscan

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"regexp"
	"slices"
	"strings"
	"unicode/utf16"
)

// hit is one secret in one text. It holds no part of the secret.
type hit struct {
	rule        *rule
	severity    string
	line        int
	fingerprint string
	start, end  int // the place, to leave out a second rule for the same text
}

const (
	maxFile       = 10 << 20
	maxHitsInText = 500
	maxTries      = 20000 // places that look like a secret, with the samples
)

// textOf gives the text of a file, or nil for a binary one.
func textOf(data []byte) []byte {
	if len(data) >= 2 && (data[0] == 0xff && data[1] == 0xfe || data[0] == 0xfe && data[1] == 0xff) {
		// The ">" of Windows PowerShell writes files of this kind.
		units := make([]uint16, 0, len(data)/2)
		for i := 2; i+1 < len(data); i += 2 {
			if data[0] == 0xff {
				units = append(units, uint16(data[i])|uint16(data[i+1])<<8)
			} else {
				units = append(units, uint16(data[i+1])|uint16(data[i])<<8)
			}
		}
		return []byte(string(utf16.Decode(units)))
	}
	if bytes.IndexByte(data[:min(len(data), 8000)], 0) >= 0 {
		return nil
	}
	return data
}

var testPlace = regexp.MustCompile(`(?i)(?:^|[/_.-])(?:tests?|testdata|specs?|__tests__|fixtures?|mocks?|examples?|samples?|docs?)(?:[/_.-]|$)`)

// scanText finds the secrets in one text. place goes into the fingerprint of
// weak secrets only.
func scanText(text []byte, place string) (out []hit, more bool) {
	for _, r := range rules {
		if r.files != nil && !r.files.MatchString(place) {
			continue
		}
		same := map[string]int{}
		places := r.matches(text)
		more = more || len(places) >= maxTries
		for _, m := range places {
			from, to := m[2], m[3]
			if from < 0 {
				continue
			}
			severity := r.check(string(text[from:to]))
			if severity == "" {
				continue
			}
			if slices.ContainsFunc(out, func(h hit) bool { return from < h.end && h.start < to }) {
				continue // a rule with more knowledge already has it
			}
			if severity == sameSeverity {
				severity = r.severity
			}
			if r.weak && testPlace.MatchString(place) {
				severity = "low"
			}
			if len(out) >= maxHitsInText {
				return out, true
			}
			h := hit{rule: r, severity: severity, line: 1 + bytes.Count(text[:from], []byte{'\n'}), start: from, end: to}
			if r.id == "aws_access_key" {
				h.start = m[0] // covers the ID as well
			}
			if r.weak {
				name := string(text[m[0]:from]) + "\x00" + string(text[to:m[1]])
				name = strings.Join(strings.Fields(name), " ")
				h.fingerprint = digest(r.id, place, name, string(rune('0'+same[name]))) // #nosec G115 -- a small count
				same[name]++
			} else {
				h.fingerprint = digest(r.id, strings.Join(strings.Fields(string(text[from:to])), ""))
			}
			out = append(out, h)
		}
	}
	slices.SortFunc(out, func(a, b hit) int { return a.start - b.start })
	return out, more
}

// matches gives the places of a rule as the regexp package does.
func (r *rule) matches(text []byte) (out [][]int) {
	if !r.setting {
		// Only the surroundings of the words are searched, which is much faster.
		for _, w := range r.windows(text) {
			part := text[w[0]:w[1]]
			if !bytes.Contains(part, []byte(r.also)) {
				continue
			}
			for _, m := range r.re.FindAllSubmatchIndex(part, maxTries-len(out)) {
				for i := range m {
					if m[i] >= 0 {
						m[i] += w[0]
					}
				}
				out = append(out, m)
			}
			if len(out) >= maxTries {
				break
			}
		}
		return out
	}
	const around = 100 // the longest name of a setting
	for from := 0; len(out) < maxTries; {
		next := nextWord(text, from)
		if next < 0 {
			break
		}
		from = next + 1
		m := r.re.FindSubmatchIndex(text[next:min(len(text), next+300)])
		if m == nil {
			continue
		}
		start := next
		for start > 0 && next-start < around && nameByte(text[start-1]) {
			start--
		}
		if r.before != nil && !r.before.Match(text[max(0, start-20):next]) {
			continue
		}
		out = append(out, []int{start, next + m[1], next + m[2], next + m[3]})
		from = next + m[1]
	}
	return out
}

// windows gives the parts of a text that hold a word of the rule, joined where
// they touch. The longest secret is far shorter than such a part.
func (r *rule) windows(text []byte) (out [][2]int) {
	const before, after = 260, 700
	for _, w := range r.words {
		for from := 0; ; {
			i := bytes.Index(text[from:], []byte(w))
			if i < 0 {
				break
			}
			at := from + i
			from = at + len(w)
			start, end := max(0, at-before), min(len(text), at+after)
			if r.also != "" { // an address ends with its line
				if n := bytes.IndexByte(text[at:end], '\n'); n >= 0 {
					end = at + n
				}
				start = max(0, at-30)
			}
			if n := len(out); n > 0 && len(r.words) == 1 && start <= out[n-1][1] {
				out[n-1][1] = end
			} else {
				out = append(out, [2]int{start, end})
			}
		}
	}
	if len(r.words) > 1 {
		slices.SortFunc(out, func(a, b [2]int) int { return a[0] - b[0] })
		joined := out[:0]
		for _, w := range out {
			if n := len(joined); n > 0 && w[0] <= joined[n-1][1] {
				joined[n-1][1] = max(joined[n-1][1], w[1])
			} else {
				joined = append(joined, w)
			}
		}
		out = joined
	}
	return out
}

// nextWord finds the next place where a name of a password or key can start.
// A regular expression with a free start takes seconds for a large file.
func nextWord(text []byte, from int) int {
	for i := from; i+4 < len(text); i++ {
		for _, w := range settingStarts[text[i]|0x20] {
			if len(text)-i >= len(w) && bytes.EqualFold(text[i:i+len(w)], w) {
				return i
			}
		}
	}
	return -1
}

var settingStarts = func() (out [256][][]byte) {
	for _, w := range []string{"passw", "passphrase", "secret", "api", "access", "private", "auth", "credential"} {
		out[w[0]] = append(out[w[0]], []byte(w))
	}
	return out
}()

func nameByte(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '.' || c == '-'
}

// digest gives 80 bits: enough to tell findings apart.
func digest(parts ...string) string {
	h := sha256.New()
	h.Write([]byte("1sec secret fingerprint 1"))
	for _, p := range parts {
		h.Write([]byte{0})
		h.Write([]byte(p))
	}
	return hex.EncodeToString(h.Sum(nil)[:10])
}
