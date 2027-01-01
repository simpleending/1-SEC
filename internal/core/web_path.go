package core

import (
	"net/url"
	"path"
	"strings"
	"unicode/utf8"
)

// PlainWebPath gives the page that a request names, or false when the address is
// written in a way that two programs may read differently. An exception must not
// open another page that way, and a block counts for all of them.
func PlainWebPath(raw string) (string, bool) {
	// Some clients send the whole address. Only then does the page not begin with
	// a slash: in /a.php/://x/posts/new it is /a.php.
	if scheme, rest, found := strings.Cut(raw, "://"); found && (strings.EqualFold(scheme, "http") || strings.EqualFold(scheme, "https")) {
		at := strings.IndexAny(rest, "/?#")
		if at < 0 {
			at = len(rest)
		}
		if raw = rest[at:]; !strings.HasPrefix(raw, "/") {
			raw = "/" + raw
		}
	}
	raw, _, _ = strings.Cut(raw, "?")
	plain, err := url.PathUnescape(raw)
	if err != nil || !strings.HasPrefix(plain, "/") || !utf8.ValidString(plain) || strings.Contains(raw, "#") || strings.ContainsAny(plain, "\\;%\x00\r\n") {
		return "", false
	}
	if clean := path.Clean(plain); plain != clean && plain != clean+"/" || strings.Count(raw, "/") != strings.Count(plain, "/") {
		return "", false
	}
	return plain, true
}

// samePages tells whether the page belongs to a place that the owner blocks, in
// any spelling that a server may take for the same: other letter sizes
// (Express, ASP.NET), more path behind the page (PHP), a format such as .json
// (Rails, Spring), and dots or spaces at the end of a name (Windows).
func samePages(place, page string) bool {
	if place == "/" {
		return page == "/"
	}
	loose := func(page string) string {
		parts := strings.Split(foldText(page), "/")
		for i := range parts {
			parts[i] = strings.TrimRight(parts[i], ". ")
		}
		return strings.Join(parts, "/")
	}
	rest, below := strings.CutPrefix(loose(page), loose(strings.TrimSuffix(place, "/")))
	return below && (rest == "" || strings.ContainsAny(rest[:1], "/.:"))
}
