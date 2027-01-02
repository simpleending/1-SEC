package exposure

import (
	"cmp"
	"regexp"
	"slices"
	"strings"
)

// commonLicenses are names of the SPDX list (https://spdx.org/licenses/) that
// packages use most. Another name is still compared and written down, only as
// text and not as a name of the list.
var commonLicenses = func() map[string]string {
	out := map[string]string{}
	for _, id := range strings.Fields(`0BSD AFL-2.1 AFL-3.0 AGPL-3.0-only AGPL-3.0-or-later Apache-1.1 Apache-2.0 Artistic-1.0 Artistic-2.0 BlueOak-1.0.0 BSD-1-Clause
		BSD-2-Clause BSD-3-Clause BSD-3-Clause-Clear BSD-4-Clause BSL-1.0 BUSL-1.1 CC-BY-3.0 CC-BY-4.0 CC-BY-SA-3.0 CC-BY-SA-4.0 CC0-1.0 CDDL-1.0 CDDL-1.1 CPL-1.0 curl
		Elastic-2.0 EPL-1.0 EPL-2.0 EUPL-1.1 EUPL-1.2 GPL-1.0-only GPL-1.0-or-later GPL-2.0-only GPL-2.0-or-later GPL-3.0-only GPL-3.0-or-later HPND ISC
		LGPL-2.0-only LGPL-2.0-or-later LGPL-2.1-only LGPL-2.1-or-later LGPL-3.0-only LGPL-3.0-or-later Libpng MIT MIT-0 MIT-CMU MPL-1.1 MPL-2.0 MS-PL MS-RL MulanPSL-2.0
		NCSA OFL-1.1 OpenSSL OSL-3.0 PostgreSQL PSF-2.0 Python-2.0 Python-2.0.1 Ruby SSPL-1.0 Unicode-3.0 Unicode-DFS-2016 Unlicense UPL-1.0 Vim W3C WTFPL X11 Zlib ZPL-2.1`) {
		out[strings.ToLower(id)] = id
	}
	return out
}()

// oldLicenses are names that the list replaced by clearer ones.
var oldLicenses = map[string]string{
	"gpl-1.0": "GPL-1.0-only", "gpl-2.0": "GPL-2.0-only", "gpl-3.0": "GPL-3.0-only", "gpl-1.0+": "GPL-1.0-or-later", "gpl-2.0+": "GPL-2.0-or-later", "gpl-3.0+": "GPL-3.0-or-later",
	"lgpl-2.0": "LGPL-2.0-only", "lgpl-2.1": "LGPL-2.1-only", "lgpl-3.0": "LGPL-3.0-only", "lgpl-2.0+": "LGPL-2.0-or-later", "lgpl-2.1+": "LGPL-2.1-or-later", "lgpl-3.0+": "LGPL-3.0-or-later",
	"agpl-3.0": "AGPL-3.0-only", "agpl-3.0+": "AGPL-3.0-or-later",
}

var licenseWord = regexp.MustCompile(`^(?:DocumentRef-[A-Za-z0-9.-]+:)?[A-Za-z0-9][A-Za-z0-9.-]*\+?$`)

var licenseSlash = regexp.MustCompile(` */ *`)

// license is a parsed SPDX expression: a name, or a list joined by AND or OR.
type license struct {
	name, with string
	any        bool // one of the parts is enough
	parts      []*license
}

// parseLicense reads an SPDX expression. It gives nil for free text, which is
// unknown and never guessed.
func parseLicense(text string) *license {
	// Older Rust packages write "MIT/Apache-2.0" or "MIT / Apache-2.0" for a choice.
	if close := licenseSlash.ReplaceAllString(strings.TrimSpace(text), "/"); !strings.ContainsAny(close, " ()") {
		text = strings.ReplaceAll(close, "/", " OR ")
	}
	words := strings.Fields(strings.NewReplacer("(", " ( ", ")", " ) ").Replace(text))
	if len(words) == 0 || len(words) > 400 {
		return nil
	}
	var choice func(depth int) *license
	is := func(word string) bool { return len(words) > 0 && strings.EqualFold(words[0], word) }
	one := func(depth int) *license {
		if depth > 32 || len(words) == 0 {
			return nil
		}
		word := words[0]
		words = words[1:]
		if word == "(" {
			l := choice(depth + 1)
			if l == nil || !is(")") {
				return nil
			}
			words = words[1:]
			return l
		}
		if !licenseWord.MatchString(word) || slices.ContainsFunc([]string{"and", "or", "with"}, func(s string) bool { return strings.EqualFold(s, word) }) {
			return nil
		}
		l := &license{name: licenseName(word)}
		if is("with") {
			if words = words[1:]; len(words) == 0 || !licenseWord.MatchString(words[0]) {
				return nil
			}
			l.with, words = words[0], words[1:]
		}
		return l
	}
	list := func(depth int, word string, next func(int) *license) *license {
		first := next(depth)
		if first == nil || !is(word) {
			return first
		}
		out := &license{any: word == "or", parts: []*license{first}}
		for is(word) {
			words = words[1:]
			l := next(depth)
			if l == nil {
				return nil
			}
			out.parts = append(out.parts, l)
		}
		return out
	}
	choice = func(depth int) *license {
		return list(depth, "or", func(depth int) *license { return list(depth, "and", one) })
	}
	l := choice(0)
	if len(words) > 0 {
		return nil
	}
	return l
}

func licenseName(word string) string {
	low := strings.ToLower(word)
	if name := oldLicenses[low]; name != "" {
		return name
	}
	if name := commonLicenses[low]; name != "" {
		return name
	}
	return word
}

func (l *license) String() string {
	if l.name != "" {
		if l.with != "" {
			return l.name + " WITH " + l.with
		}
		return l.name
	}
	var out []string
	for _, p := range l.parts {
		text := p.String()
		if len(p.parts) > 0 {
			text = "(" + text + ")"
		}
		out = append(out, text)
	}
	if l.any {
		return strings.Join(out, " OR ")
	}
	return strings.Join(out, " AND ")
}

// allowed needs one permitted part of a choice and all parts otherwise. An
// exception only gives more rights, so the licence alone is enough.
func (l *license) allowed(list map[string]bool) bool {
	if l.name != "" {
		return list[strings.ToLower(l.name)] || l.with != "" && list[strings.ToLower(l.name+" WITH "+l.with)]
	}
	for _, p := range l.parts {
		if p.allowed(list) == l.any {
			return l.any
		}
	}
	return !l.any
}

// LicenseIssue is a package under a licence that is not in the list.
type LicenseIssue struct {
	Scope   string   `json:"ecosystem"`
	Name    string   `json:"package"`
	Version string   `json:"version"`
	License string   `json:"license"`
	Files   []string `json:"files"`
}

// CheckLicenses compares the packages with a list of permitted licences. A
// package whose file names no licence is counted as not checked.
func (p *Project) CheckLicenses(list []string) []LicenseIssue {
	permitted := map[string]bool{}
	for _, name := range list {
		if base, with, ok := strings.Cut(name, " WITH "); ok {
			permitted[strings.ToLower(licenseName(base)+" WITH "+with)] = true
		} else {
			permitted[strings.ToLower(cmp.Or(namedLicense(name), licenseName(name)))] = true
		}
	}
	out, none, unread := []LicenseIssue{}, 0, 0
	for i := range p.Packages {
		pkg := &p.Packages[i]
		if pkg.License == "" {
			none++
			continue
		}
		l := readLicense(pkg.License)
		if l == nil && !permitted[strings.ToLower(pkg.License)] {
			unread++
			continue
		}
		if l != nil && !l.allowed(permitted) {
			out = append(out, LicenseIssue{pkg.Scope, pkg.Name, pkg.Version, l.String(), pkg.Files})
		}
	}
	if none > 0 {
		p.unchecked("", "%d packages have no licence that is known here", none)
	}
	if unread > 0 {
		p.unchecked("", "%d packages describe their licence in words that do not name one licence clearly", unread)
	}
	return out
}
