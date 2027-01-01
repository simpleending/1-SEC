package mailfile

import (
	"html"
	"regexp"
	"strings"
	"unicode/utf16"
)

// The letters that Windows-1252 has where ISO-8859-1 has control characters.
var windows1252 = [32]rune{'€', 0xFFFD, '‚', 'ƒ', '„', '…', '†', '‡', 'ˆ', '‰', 'Š', '‹', 'Œ', 0xFFFD, 'Ž', 0xFFFD,
	0xFFFD, '‘', '’', '“', '”', '•', '–', '—', '˜', '™', 'š', '›', 'œ', 0xFFFD, 'ž', 'Ÿ'}

// text turns bytes into UTF-8. Of a character set that it does not know, it
// keeps the ASCII letters and says so.
func (r *reader) text(data []byte, charset string) string {
	letter := func(c byte) rune { return 0xFFFD }
	switch strings.ToLower(strings.TrimSpace(charset)) {
	case "", "utf-8", "utf8", "us-ascii", "ascii":
		return strings.ToValidUTF8(string(data), "\uFFFD")
	case "iso-8859-1", "latin1", "windows-1252", "cp1252", "iso-8859-15":
		letter = func(c byte) rune {
			if c < 0xa0 {
				return windows1252[c-0x80]
			}
			return rune(c)
		}
	case "windows-1251", "cp1251":
		letter = func(c byte) rune {
			if c >= 0xc0 {
				return 'А' + rune(c-0xc0)
			}
			return 0xFFFD
		}
	case "utf-16", "utf-16le", "utf-16be":
		big := strings.HasSuffix(strings.ToLower(strings.TrimSpace(charset)), "be") || len(data) > 1 && data[0] == 0xfe && data[1] == 0xff
		units := make([]uint16, len(data)/2)
		for i := range units {
			a, b := uint16(data[2*i]), uint16(data[2*i+1])
			if big {
				a, b = b, a
			}
			units[i] = a | b<<8
		}
		return strings.TrimPrefix(string(utf16.Decode(units)), "\uFEFF")
	default:
		r.gap("a text uses a character set that this reader does not know; only its plain Latin letters were read")
	}
	var out strings.Builder
	for _, c := range data {
		if c < 0x80 {
			out.WriteByte(c)
		} else {
			out.WriteRune(letter(c))
		}
	}
	return out.String()
}

var (
	linkTarget = regexp.MustCompile(`(?is)\s(?:href|action)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'>]+))`)
	tagName    = regexp.MustCompile(`^/?[a-zA-Z][a-zA-Z0-9]*`)
	webScheme  = regexp.MustCompile(`(?i)^https?:`)
)

// htmlText returns what a reader of the page sees, and the address behind each
// link and form, because the visible text can name another one.
func htmlText(page string) string {
	var out strings.Builder
	budget := 4 * maxHTML // letters looked at twice, so that broken markup stays cheap
	for page != "" {
		at := strings.IndexByte(page, '<')
		if at < 0 {
			at = len(page)
		}
		out.WriteString(html.UnescapeString(page[:at]))
		if page = page[at:]; page == "" {
			break
		}
		if strings.HasPrefix(page, "<!--") {
			_, page, _ = strings.Cut(page, "-->")
			continue
		}
		name := strings.ToLower(tagName.FindString(page[1:]))
		if name == "" && !strings.HasPrefix(page, "<!") && !strings.HasPrefix(page, "<?") {
			out.WriteByte('<') // "a < b"
			page = page[1:]
			continue
		}
		end := tagEnd(page, &budget)
		tag := page[:end]
		page = page[end:]
		switch name {
		case "script", "style", "title":
			close := indexFold(page, "</"+name)
			if close < 0 {
				close = len(page)
			}
			page = page[close:]
		case "a", "form", "area":
			if m := linkTarget.FindStringSubmatch(tag); m != nil {
				address := strings.Map(func(c rune) rune {
					if c == '\t' || c == '\n' || c == '\r' {
						return -1
					}
					return c
				}, strings.TrimSpace(html.UnescapeString(m[1]+m[2]+m[3])))
				if scheme := webScheme.FindString(address); scheme != "" {
					out.WriteString(" " + strings.ToLower(scheme) + strings.ReplaceAll(address[len(scheme):], "\\", "/") + " ")
				}
			}
		case "br", "p", "div", "tr", "td", "li", "table", "/p", "/div", "/tr", "/td", "/li", "h1", "h2", "h3", "/h1", "/h2", "/h3", "/table":
			out.WriteByte('\n')
		}
	}
	return blankLines.ReplaceAllString(out.String(), "\n")
}

var blankLines = regexp.MustCompile(`[ \t\r]*\n\s*`)

// tagEnd returns the place after the tag that page starts with. A ">" inside
// quotes does not end it, unless the quote never closes.
func tagEnd(page string, budget *int) int {
	quote := byte(0)
	for i := 1; i < len(page) && *budget > 0; i++ {
		*budget--
		switch c := page[i]; {
		case quote != 0:
			if c == quote {
				quote = 0
			}
		case c == '"' || c == '\'':
			quote = c
		case c == '>':
			return i + 1
		}
	}
	if end := strings.IndexByte(page, '>'); end >= 0 {
		return end + 1
	}
	return len(page)
}

// indexFold finds lower-case ASCII text in any case.
func indexFold(page, want string) int {
	for from := 0; ; {
		at := strings.IndexByte(page[from:], want[0])
		if at < 0 || len(page)-from-at < len(want) {
			return -1
		}
		if strings.EqualFold(page[from+at:from+at+len(want)], want) {
			return from + at
		}
		from += at + 1
	}
}
