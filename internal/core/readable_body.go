package core

import (
	"bytes"
	"compress/gzip"
	"io"
	"regexp"
	"strings"
	"unicode/utf8"
)

// Packed reports a body that was sent compressed. Forms never are: these are
// recordings and counters, which may hold the markup of a whole page.
func Packed(body string) bool {
	_, ok := gzipBytes(body[:min(len(body), 8)])
	return ok
}

const (
	unpackedMax = 1 << 20 // bytes read from a compressed body
	runMin      = 12      // letters in a row that count as text inside other data
)

// ReadableBody returns the text that a body carries. A compressed body is
// unpacked. Of other data, such as a recording or a counter file, only the runs
// of plain characters stay: rules written for text match random bytes by
// accident. Text comes back unchanged.
func ReadableBody(body string) string {
	if packed, ok := gzipBytes(body); ok {
		if r, err := gzip.NewReader(bytes.NewReader(packed)); err == nil {
			// A cut stream still gives what came before the cut.
			plain, _ := io.ReadAll(io.LimitReader(r, unpackedMax))
			if len(plain) > 0 {
				body = string(plain)
			}
		}
	}
	if !isBinary(body) {
		return body
	}
	var out strings.Builder
	start := 0
	keep := func(end int) {
		if end-start >= runMin {
			out.WriteString(body[start:end])
			out.WriteByte('\n')
		}
	}
	for i := 0; i < len(body); i++ {
		if c := body[i]; c < ' ' && c != '\t' || c > '~' {
			keep(i)
			start = i + 1
		}
	}
	keep(len(body))
	return out.String()
}

// gzipBytes finds a gzip stream, also when each of its bytes was turned into a
// character on the way.
func gzipBytes(body string) ([]byte, bool) {
	if strings.HasPrefix(body, "\x1f\x8b\x08") {
		return []byte(body), true
	}
	if !strings.HasPrefix(body, "\x1f\u008b\x08") {
		return nil, false
	}
	out := make([]byte, 0, len(body))
	for _, r := range body {
		if r > 0xff {
			return nil, false
		}
		// #nosec G115 -- r is at most 0xff.
		out = append(out, byte(r))
	}
	return out, true
}

// isBinary looks for characters that nobody types: more than one in fifty.
func isBinary(body string) bool {
	if len(body) < 64 {
		return false
	}
	head := body[:min(len(body), 4096)]
	odd, all := 0, 0
	for i, r := range head {
		all++
		if r < ' ' && r != '\t' && r != '\n' && r != '\r' || r >= 0x7f && r < 0xa0 ||
			r == utf8.RuneError && i < len(head)-utf8.UTFMax {
			odd++
		}
	}
	return odd*50 > all
}

// A program tells its version ("version":"127.0.6533.73") or the address it
// came from ("server_ip":"10.0.0.7") in the same form as an address to visit.
var reportedNumber = regexp.MustCompile(`(?i)(?:\bv(?:er)?|version\w{0,12}|_ip\\*")\\*["']?\s*[=:]\s*\\*["']?\d{1,5}(?:\.\d{1,5}){3}(?:-\w+)?(?::\d{1,5})?(\\*["'&,;\s}]|$)`)

// WithoutReportedNumbers removes version numbers and reported addresses, for
// rules that look for an address the server is asked to visit.
func WithoutReportedNumbers(text string) string {
	if strings.Count(text, ".") < 3 {
		return text
	}
	return reportedNumber.ReplaceAllString(text, "$1")
}
