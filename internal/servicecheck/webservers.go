package servicecheck

import (
	"errors"
	"fmt"
	"io/fs"
	"path"
	"regexp"
	"slices"
	"strings"
)

const (
	maxParts = 100  // parts of Apache inside each other
	maxPart  = 1000 // letters in the line that opens one
)

// Versions of TLS that browsers gave up in 2020.
var oldTLS = []string{"SSLv2", "SSLv3", "TLSv1", "TLSv1.0", "TLSv1.1"}

// Folders that hold more than the files of a web site.
var wideFolders = []string{"/", "/etc", "/root", "/home", "/var", "/usr", "/tmp", "/proc"}

// ── nginx ────────────────────────────────────────────────────────────────────

// directive is one line of nginx, with the lines in its braces.
type directive struct {
	name  string
	args  []string
	file  string
	line  int
	block []*directive
}

func (d *directive) where() string { return fmt.Sprintf("%s line %d", d.file, d.line) }

// decodedPath is the address after nginx has decoded it, so %0d%0a is a line
// break in it and starts a header of the attacker.
var decodedPath = regexp.MustCompile(`\$\{?(?:uri|document_uri)\b`)

func checkNginx(v *server) {
	tree := v.nginxFile(v.main, 0)
	var old, unset, listing, above, breaks, wide []string
	// walk goes through a block. Settings of the block around it still count.
	var walk func(block []*directive, protocols *directive, place string)
	walk = func(block []*directive, protocols *directive, place string) {
		tls := (*directive)(nil)
		for _, d := range block {
			if d.name == "ssl_protocols" {
				protocols = d
				for _, version := range d.args {
					if slices.Contains(oldTLS, version) {
						old = append(old, d.where()+" allows "+version)
					}
				}
			}
			if d.name == "listen" && slices.Contains(d.args, "ssl") || d.name == "ssl" && len(d.args) > 0 && d.args[0] == "on" {
				tls = d
			}
		}
		if tls != nil && protocols == nil {
			unset = append(unset, tls.where())
		}
		for _, d := range block {
			first := ""
			if len(d.args) > 0 {
				first = d.args[0]
			}
			switch d.name {
			case "autoindex":
				if first == "on" {
					listing = append(listing, d.where()+" shows the names of all files")
				}
			case "alias":
				if place != "" && !strings.HasSuffix(place, "/") && strings.HasSuffix(first, "/") {
					place, first := clip(place), clip(first)
					above = append(above, fmt.Sprintf("%s: location %s with alias %s also gives out the folder above, through %s../", d.where(), place, first, place))
				}
			case "root":
				if slices.Contains(wideFolders, path.Clean(first)) {
					wide = append(wide, d.where()+" gives out "+first)
				}
			case "return", "add_header", "proxy_set_header", "proxy_pass":
				// A fixed answer with a body puts the text below the headers.
				if d.name == "return" && len(d.args) > 1 && !strings.HasPrefix(first, "3") {
					continue
				}
				if decodedPath.MatchString(strings.Join(d.args, " ")) {
					breaks = append(breaks, d.where()+": "+d.name+" uses the decoded address")
				}
			case "rewrite":
				if len(d.args) > 1 && (slices.Contains(d.args[2:], "redirect") || slices.Contains(d.args[2:], "permanent") || strings.HasPrefix(d.args[1], "http")) && decodedPath.MatchString(d.args[1]) {
					breaks = append(breaks, d.where()+": rewrite uses the decoded address")
				}
			}
			if d.block == nil {
				continue
			}
			inner := ""
			if d.name == "location" {
				switch {
				case len(d.args) == 1 && !strings.HasPrefix(first, "@"):
					inner = first
				case len(d.args) == 2 && first == "^~":
					inner = d.args[1]
				}
			} else if d.name == "if" {
				inner = place
			}
			walk(d.block, protocols, inner)
		}
	}
	walk(tree, nil, "")

	const test = " Then run nginx -t and reload nginx."
	v.judgeTLS("nginx_tls", "Set ssl_protocols TLSv1.2 TLSv1.3."+test, old, unset, "ssl_protocols", "nginx before 1.23.4")
	v.judge("nginx_listing", "Folders do not show their files", "Remove autoindex on, or accept it for a folder of downloads."+test, listing, "autoindex is off")
	v.judge("nginx_alias", "An alias does not open the folder above it", "End the location with a slash when the alias ends with one."+test, above, "no alias does")
	v.judge("nginx_line_breaks", "Visitors cannot put line breaks into headers", "Use $request_uri in place of $uri and $document_uri in these lines. With proxy_pass, leave the address out."+test, breaks, "no header or redirect uses the decoded address")
	v.judge("nginx_folders", "No folder of the system is given out", "Name the folder of the web site."+test, wide, "no root is a folder of the system")
}

// clip shortens a name that is shown.
func clip(name string) string {
	if len(name) > 200 {
		return strings.ToValidUTF8(name[:200], "") + "..."
	}
	return name
}

// judgeTLS is unknown when TLS is on and nobody says which versions.
func (v *server) judgeTLS(id, fix string, old, unset []string, setting, before string) {
	const title = "Old versions of TLS are off"
	if len(old) == 0 && len(unset) > 0 {
		v.unknown(id, title, fmt.Sprintf("%s is not set for %s. Then the version and the system decide: %s allows TLS 1.0 and 1.1. Look with 1sec check tls", setting, list(unset), before))
		return
	}
	v.judge(id, title, fix+" Look at the result with 1sec check tls, because the system can refuse old versions too.", old, "no setting allows a version before 1.2")
}

func (v *server) nginxFile(name string, depth int) []*directive {
	text, err := v.open(name)
	if err != nil || depth > maxDepth {
		v.miss(name, orDepth(err))
		return nil
	}
	p := &nginxReader{text: text, file: name, line: 1}
	block := p.block(0)
	if p.err != nil {
		v.miss(name, p.err)
	}
	return v.nginxIncludes(block, depth)
}

// nginxIncludes puts the files that the lines name in their place. Names are
// relative to the folder of the main file.
func (v *server) nginxIncludes(block []*directive, depth int) []*directive {
	out := make([]*directive, 0, len(block))
	for _, d := range block {
		if d.name != "include" || len(d.args) != 1 {
			if d.block != nil {
				d.block = v.nginxIncludes(d.block, depth)
			}
			out = append(out, d)
			continue
		}
		target := full(path.Dir(v.main), d.args[0])
		files, err := v.disk.include(target)
		if err != nil {
			v.miss(target, err)
		}
		for _, file := range files {
			out = append(out, v.nginxFile(file, depth+1)...)
		}
	}
	return out
}

type nginxReader struct {
	text, file string
	at, line   int
	err        error
}

// block reads up to the brace that closes it, or to the end of the file.
func (p *nginxReader) block(depth int) []*directive {
	out := []*directive{}
	var now *directive
	for p.err == nil {
		word, quoted := p.word()
		switch {
		case p.err != nil:
		case word == "" && !quoted: // the end
			if depth > 0 || now != nil {
				p.err = errors.New("it ends in the middle")
			}
			return out
		case !quoted && word == ";":
			if now != nil {
				out = append(out, now)
			}
			now = nil
		case !quoted && word == "{":
			if now == nil || depth > 50 {
				p.err = fmt.Errorf("line %d cannot be read", p.line)
				return out
			}
			if strings.HasSuffix(now.name, "_by_lua_block") {
				p.skipProgram()
				now.block = []*directive{}
			} else {
				now.block = p.block(depth + 1)
			}
			out = append(out, now)
			now = nil
		case !quoted && word == "}":
			if depth == 0 || now != nil {
				p.err = fmt.Errorf("line %d cannot be read", p.line)
			}
			return out
		case now == nil:
			now = &directive{name: word, file: p.file, line: p.line}
		default:
			now.args = append(now.args, word)
		}
	}
	return out
}

func (p *nginxReader) word() (word string, quoted bool) {
	for p.at < len(p.text) {
		switch c := p.text[p.at]; {
		case c == '\n':
			p.line++
			p.at++
		case c == ' ' || c == '\t' || c == '\r':
			p.at++
		case c == '#':
			if end := strings.IndexByte(p.text[p.at:], '\n'); end >= 0 {
				p.at += end
			} else {
				p.at = len(p.text)
			}
		case c == ';' || c == '{' || c == '}':
			p.at++
			return string(c), false
		case c == '"' || c == '\'':
			return p.quoted(c), true
		default:
			start := p.at
			for p.at < len(p.text) {
				c := p.text[p.at]
				if c == '\\' {
					p.at += 2
					continue
				}
				if c == '$' && strings.HasPrefix(p.text[p.at:], "${") {
					end := strings.IndexAny(p.text[p.at:], "}\n")
					if end < 0 { // nothing closes it
						p.at = len(p.text)
						continue
					}
					p.at += end
					if p.text[p.at] == '}' {
						p.at++
					}
					continue
				}
				if strings.IndexByte(" \t\r\n;{", c) >= 0 {
					break
				}
				p.at++
			}
			p.at = min(p.at, len(p.text))
			return p.text[start:p.at], false
		}
	}
	return "", false
}

func (p *nginxReader) quoted(quote byte) string {
	var out strings.Builder
	for p.at++; p.at < len(p.text); p.at++ {
		c := p.text[p.at]
		if c == quote {
			p.at++
			return out.String()
		}
		if c == '\\' && p.at+1 < len(p.text) {
			p.at++
			if c = p.text[p.at]; c != quote && c != '\\' {
				out.WriteByte('\\')
			}
		}
		if c == '\n' {
			p.line++
		}
		out.WriteByte(c)
	}
	p.err = errors.New("it ends inside quotes")
	return ""
}

// skipProgram jumps over a block of Lua by counting its braces.
func (p *nginxReader) skipProgram() {
	for open := 1; p.at < len(p.text); p.at++ {
		switch p.text[p.at] {
		case '\n':
			p.line++
		case '{':
			open++
		case '}':
			if open--; open == 0 {
				p.at++
				return
			}
		}
	}
	p.err = errors.New("it ends inside a program")
}

// ── Apache ───────────────────────────────────────────────────────────────────

// apacheReader goes through the lines in the order of Apache. Parts that depend
// on a module or a name count as active, because their condition is not known.
type apacheReader struct {
	v         *server
	folder    string // ServerRoot
	names     map[string]string
	named     int          // letters that names were replaced by
	parts     []apachePart // the open parts
	number    int
	old       []string
	engine    []string
	protocols bool
	listing   map[string]string // a place, to the line that shows its files
	places    []string          // all places of listing, in order
	root      apacheAccess      // what <Directory /> says
	status    map[string]apacheAccess
	order     []string // places with a status page
	pages     map[string]bool
	trace     string
}

// apachePart is a part such as <Directory /var/www>. Two parts of one name are
// about the same place, and the later one wins.
type apachePart struct {
	kind, name string
	number     int
}

type apacheAccess struct {
	says, where string // granted, denied or nothing
	number      int    // of the part that says it
}

// add takes what a line says. Lines of one part can say the same thing in an
// old and in a new form, for two versions of a module, so there one closed form
// is enough.
func (s *apacheAccess) add(says, where string, number int) {
	if s.number != number || s.says != "denied" {
		*s = apacheAccess{says, where, number}
	}
}

func checkApache(v *server) {
	a := &apacheReader{v: v, folder: path.Dir(v.main), names: map[string]string{}, listing: map[string]string{}, status: map[string]apacheAccess{}, pages: map[string]bool{}, trace: "on"}
	if path.Base(a.folder) == "conf" {
		a.folder = path.Dir(a.folder)
	}
	a.file(v.main, 0)
	const test = " Then run apachectl configtest and reload Apache."
	if a.protocols {
		a.engine = nil
	}
	v.judgeTLS("apache_tls", "Set SSLProtocol -all +TLSv1.2 +TLSv1.3."+test, a.old, a.engine, "SSLProtocol", "an older Apache")
	var listing []string
	for _, place := range a.places {
		if line := a.listing[place]; line != "" {
			listing = append(listing, line)
		}
	}
	v.judge("apache_listing", "Folders do not show their files", "Write Options -Indexes, or accept it for a folder of downloads."+test, listing, "no folder has Indexes")
	var open []string
	switch a.root.says {
	case "granted":
		open = []string{a.root.where + " opens the whole disk"}
	case "":
		open = v.absent("no <Directory /> with Require all denied, so every folder that an alias or link reaches is open")
	}
	v.judge("apache_root", "The disk is closed, except for named folders", "Write <Directory /> with Require all denied, and open the folders of the web sites one by one."+test, open, "<Directory /> is closed")
	var seen []string
	for _, place := range a.order {
		if a.status[place].says != "denied" {
			seen = append(seen, place+" shows the state or settings of the server to everybody")
		}
	}
	v.judge("apache_status", "The status pages are not for everybody", "Write Require local into the part for server-status and server-info."+test, seen, "no open status page")
	var trace []string
	if a.trace != "off" {
		trace = v.absent("TraceEnable is not off")
	}
	v.judge("apache_trace", "The method TRACE is off", "Write TraceEnable off."+test, trace, "TraceEnable is off")
}

var apacheName = regexp.MustCompile(`\$\{([A-Za-z0-9_]+)\}`)

func (a *apacheReader) file(name string, depth int) {
	text, err := a.v.open(name)
	if err != nil || depth > maxDepth {
		a.v.miss(name, orDepth(err))
		return
	}
	number, start := 0, 0
	var whole strings.Builder
	for line := range strings.Lines(text) {
		number++
		if whole.Len() == 0 {
			start = number
		}
		line = strings.TrimRight(line, "\r\n")
		if before, ok := strings.CutSuffix(line, `\`); ok {
			whole.WriteString(before + " ")
			continue
		}
		line = strings.TrimSpace(whole.String() + line)
		whole.Reset()
		if line == "" || line[0] == '#' {
			continue
		}
		line = apacheName.ReplaceAllStringFunc(line, func(use string) string {
			value, ok := a.names[use[2:len(use)-1]]
			if !ok {
				return use
			}
			if a.named+len(value) > maxFile { // names made of names can grow without end
				a.v.miss(name, errors.New("its names stand for too much text"))
				return use
			}
			a.named += len(value)
			return value
		})
		a.line(line, fmt.Sprintf("%s line %d", name, start), depth)
	}
}

func (a *apacheReader) line(line, where string, depth int) {
	if inner, ok := strings.CutPrefix(line, "</"); ok {
		kind := strings.ToLower(strings.TrimRight(inner, "> \t"))
		for i := len(a.parts) - 1; i >= 0; i-- {
			if a.parts[i].kind == kind {
				a.parts = a.parts[:i]
				break
			}
		}
		return
	}
	if inner, ok := strings.CutPrefix(line, "<"); ok {
		words := apacheWords(strings.TrimSuffix(strings.TrimSpace(inner), ">"))
		if len(words) == 0 {
			return
		}
		if len(a.parts) >= maxParts || len(inner) > maxPart {
			a.v.miss(a.v.main, errors.New("its parts are too long or too deep inside each other"))
			return
		}
		a.number++
		a.parts = append(a.parts, apachePart{strings.ToLower(words[0]), strings.Join(words[1:], " "), a.number})
		return
	}
	words := apacheWords(line)
	if len(words) == 0 {
		return
	}
	args := words[1:]
	first := ""
	if len(args) > 0 {
		first = args[0]
	}
	switch strings.ToLower(words[0]) {
	case "serverroot":
		a.folder = first
	case "define":
		if len(args) > 1 {
			a.names[first] = args[1]
		}
	case "include", "includeoptional":
		a.include(first, strings.EqualFold(words[0], "include"), depth)
	case "sslengine":
		if strings.EqualFold(first, "on") {
			a.engine = append(a.engine, where)
		}
	case "sslprotocol":
		a.protocols = true
		if old := oldProtocols(args); len(old) > 0 {
			a.old = append(a.old, where+" allows "+strings.Join(old, " and "))
		}
	case "options":
		a.options(args, where)
	case "traceenable":
		a.trace = strings.ToLower(first)
	case "require", "allow", "deny":
		a.access(strings.ToLower(strings.Join(words, " ")), where)
	case "sethandler":
		if handler := strings.ToLower(first); handler == "server-status" || handler == "server-info" {
			if place := a.inside(); !a.pages[place] {
				a.pages[place] = true
				a.order = append(a.order, place)
			}
		}
	}
}

// options follows Indexes through the lines of one place. Names without a sign
// replace what was said before.
func (a *apacheReader) options(words []string, where string) {
	place := a.inside()
	line := where + " shows the names of all files in " + place
	if _, known := a.listing[place]; !known {
		a.places = append(a.places, place)
		a.listing[place] = ""
	}
	for i, word := range words {
		name := strings.ToLower(strings.TrimLeft(word, "+-"))
		if i == 0 && name == strings.ToLower(word) {
			a.listing[place] = ""
		}
		if name != "indexes" && name != "all" {
			continue
		}
		if word[0] == '-' {
			a.listing[place] = ""
			continue
		}
		a.listing[place] = line
	}
}

// inside names the innermost part that is a place. One in a virtual host is
// another place than the same one outside.
func (a *apacheReader) inside() string {
	place, host := "", ""
	for i := len(a.parts) - 1; i >= 0; i-- {
		switch part := a.parts[i]; part.kind {
		case "directory", "directorymatch", "location", "locationmatch", "files", "filesmatch":
			if place == "" {
				name := part.name
				if len(name) > 1 {
					name = strings.TrimSuffix(name, "/")
				}
				place = fmt.Sprintf("<%s %s>", part.kind, name)
			}
		case "virtualhost":
			host = fmt.Sprintf("<%s %s>", part.kind, part.name)
		}
	}
	switch {
	case place == "" && host == "":
		return "the whole server"
	case place == "" || host == "":
		return place + host
	}
	return place + " of " + host
}

// access notes what a part says about who may come in. Anything else than
// "everybody" counts as closed.
func (a *apacheReader) access(rule, where string) {
	says := "denied"
	if rule == "require all granted" || rule == "allow from all" {
		says = "granted"
	}
	number := 0
	for _, part := range a.parts {
		switch part.kind {
		case "directory", "directorymatch", "location", "locationmatch", "files", "filesmatch", "virtualhost":
			number = part.number
		}
	}
	place := a.inside()
	if place == "<directory />" {
		a.root.add(says, where, number)
	}
	status := a.status[place]
	status.add(says, where, number)
	a.status[place] = status
}

func (a *apacheReader) include(name string, needed bool, depth int) {
	if name == "" {
		return
	}
	if depth > maxDepth { // such as a link to the folder above
		a.v.miss(name, orDepth(nil))
		return
	}
	target := full(a.folder, name)
	if a.v.disk.isFolder(target) {
		names, err := a.v.disk.names(target)
		if err != nil {
			a.v.miss(target, err)
		}
		for _, inner := range names {
			a.include(path.Join(target, inner), needed, depth+1)
		}
		return
	}
	files, err := a.v.disk.include(target)
	if err != nil && (needed || !errors.Is(err, fs.ErrNotExist)) {
		a.v.miss(target, err)
	}
	for _, file := range files {
		if a.v.disk.isFolder(file) {
			a.include(file, needed, depth+1)
			continue
		}
		a.file(file, depth+1)
	}
}

// oldProtocols works out a list such as "all -SSLv3 +TLSv1.2". A name without a
// sign replaces what stands before it.
func oldProtocols(words []string) (old []string) {
	all := []string{"tlsv1", "tlsv1.1", "tlsv1.2", "tlsv1.3"} // SSLv3 is no part of today's programs
	on := map[string]bool{}
	for _, word := range words {
		sign, name := byte(0), strings.ToLower(word)
		if name != "" && (name[0] == '+' || name[0] == '-') {
			sign, name = name[0], name[1:]
		}
		names := []string{name}
		if name == "all" {
			names = all
		}
		if sign == 0 {
			clear(on)
		}
		for _, n := range names {
			on[n] = sign != '-'
		}
	}
	for _, name := range oldTLS {
		if on[strings.ToLower(name)] {
			old = append(old, name)
		}
	}
	return old
}

func apacheWords(line string) (words []string) {
	for line = strings.TrimSpace(line); line != ""; line = strings.TrimSpace(line) {
		if quote := line[0]; quote == '"' || quote == '\'' {
			if end := strings.IndexByte(line[1:], quote); end >= 0 {
				words = append(words, line[1:end+1])
				line = line[end+2:]
				continue
			}
		}
		end := strings.IndexAny(line, " \t")
		if end < 0 {
			end = len(line)
		}
		words = append(words, line[:end])
		line = line[end:]
	}
	return words
}
