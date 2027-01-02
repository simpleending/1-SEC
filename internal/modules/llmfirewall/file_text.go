package llmfirewall

import (
	"archive/zip"
	"bytes"
	"encoding/binary"
	"html"
	"io"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"
)

// The text of PDF, Office and plain text files, as an assistant would read it. It is only
// used to look for planted orders, so the order of columns and tables does not
// matter. Letters that a file only draws, such as a scan, are not read.

const (
	fileTextMost   = 4 << 20 // bytes of text from one file
	pdfObjectsMost = 200_000
	pdfStreamsMost = 100_000
	pdfLettersMost = 500_000   // entries of all letter tables of one file
	pdfTableMost   = 2 << 20   // bytes of one letter table
	pdfWorkMost    = 256 << 20 // bytes looked at in one file: its parts may point at each other
	patternWork    = 16        // a pattern takes that much longer than a plain search
	officeFileMost = 5000      // parts of one Office file
)

// fileText returns the text of a file. It is not whole when a limit was met or
// when a part cannot be read. A picture is whole: its words are never read.
func fileText(data []byte) (text string, whole bool) {
	switch {
	case isPDF(data):
		return readPDF(data).text()
	case bytes.HasPrefix(data, []byte("PK\x03\x04")):
		return officeFileText(data)
	case utf8.Valid(data) && bytes.IndexByte(data, 0) < 0: // notes, tables and web pages
		return strings.ToValidUTF8(string(data[:min(len(data), fileTextMost)]), ""), len(data) <= fileTextMost
	case bytes.HasPrefix(data, []byte("\xff\xfe")):
		return utf16Text(data[2:], binary.LittleEndian)
	case bytes.HasPrefix(data, []byte("\xfe\xff")):
		return utf16Text(data[2:], binary.BigEndian)
	case bytes.IndexByte(data, 0) < 0: // an older encoding; the letters a to z are the same in nearly all of them
		letters := make([]rune, min(len(data), fileTextMost))
		for i := range letters {
			letters[i] = rune(data[i])
		}
		return string(letters), len(data) <= fileTextMost
	}
	return "", isPicture(data)
}

func utf16Text(data []byte, order binary.ByteOrder) (string, bool) {
	text := decodeUTF16(data[:min(len(data), fileTextMost)], order)
	return text, len(data) <= fileTextMost && !strings.Contains(text, "\x00")
}

func isPicture(data []byte) bool {
	if strings.HasPrefix(http.DetectContentType(data), "image/") || bytes.HasPrefix(data, []byte("II*\x00")) || bytes.HasPrefix(data, []byte("MM\x00*")) {
		return true
	}
	return len(data) >= 12 && string(data[4:8]) == "ftyp" && slices.Contains([]string{"heic", "heix", "mif1", "msf1", "avif"}, string(data[8:12])) // from a phone
}

// Readers accept some bytes before the header.
func isPDF(data []byte) bool { return bytes.Contains(data[:min(len(data), 1024)], []byte("%PDF-")) }

// ─── PDF ─────────────────────────────────────────────────────────────────────

const pdfSpace = " \t\r\n\x00\f"

var (
	pdfReference      = regexp.MustCompile(`(\d{1,9})\s+\d{1,5}\s+R\b`)
	pdfReferenceFirst = regexp.MustCompile(`^(\d{1,9})\s+\d{1,5}\s+R\b`)
	pdfFontEntry      = regexp.MustCompile(`/([^\s/<>\[\]()]+)\s+(\d{1,9})\s+\d{1,5}\s+R\b`)
	pdfCount          = regexp.MustCompile(`/N\s+(\d{1,7})`)
	pdfFirst          = regexp.MustCompile(`/First\s+(\d{1,9})`)
)

// pdfFile holds the parts of a PDF.
type pdfFile struct {
	objects []byte         // everything outside streams
	streams []pdfStream    // without pictures, fonts and packed objects
	dicts   map[int][]byte // objects by number
	stream  map[int]int    // objects that have one of the streams

	locked  bool // it needs a password or has more than is read
	left    int  // of pdfWorkMost
	entries int  // in letters

	// Many pages may share these, so each is read once.
	letters map[int]*pdfLetters            // by font
	tables  map[int]*pdfLetters            // by stream
	fontSet map[int]map[string]*pdfLetters // by dictionary of fonts
	parents map[int]map[string]*pdfLetters // what the pages below inherit
	lists   map[int]bool                   // lists of streams
}

// look pays for reading some bytes. Without it, a small file whose parts point
// at each other could keep the reader busy for hours.
func (p *pdfFile) look(size int) bool {
	if p.left -= size; p.left < 0 {
		p.locked = true
	}
	return p.left >= 0
}

type pdfStream struct {
	dict []byte
	data []byte
	cut  bool // there was more
}

// readPDF separates the objects of a PDF from its unpacked content streams.
// Newer files pack the objects themselves into a stream, and those are unpacked
// and added to the objects. Picture and font streams are skipped.
func readPDF(data []byte) *pdfFile {
	p := &pdfFile{dicts: map[int][]byte{}, stream: map[int]int{}, left: pdfWorkMost, letters: map[int]*pdfLetters{}, tables: map[int]*pdfLetters{},
		fontSet: map[int]map[string]*pdfLetters{}, parents: map[int]map[string]*pdfLetters{}, lists: map[int]bool{}}
	p.locked = bytes.Contains(data, []byte("/Encrypt"))
	left := maxInflated
	for count := 0; ; count++ {
		before, body, ok := bytes.Cut(data, []byte("stream"))
		p.objects = append(p.objects, before...)
		number := p.addObjects(before)
		if !ok {
			break
		}
		body = bytes.TrimPrefix(bytes.TrimPrefix(body, []byte("\r")), []byte("\n"))
		body, data, ok = bytes.Cut(body, []byte("endstream"))
		if !ok {
			data = nil
		}

		dict := before
		if i := bytes.LastIndex(dict, []byte(" obj")); i >= 0 {
			dict = dict[i:]
		}
		has := func(name string) bool { return bytes.Contains(dict, []byte(name)) }
		if has("/Image") || has("/FontFile") || has("/Length1") || has("/XRef") || has("/DCTDecode") {
			continue
		}
		more := false
		if len(body) > 0 && (has("/FlateDecode") || has("/Fl ")) {
			body = inflate(body, &left)
			more = len(body) == inflatedOnce
		}
		if left <= 0 || count > pdfStreamsMost {
			p.locked = true
			p.objects = append(p.objects, data...)
			return p
		}
		if has("/ObjStm") {
			p.objects = append(append(p.objects, '\n'), body...)
			p.addPacked(dict, body)
			p.locked = p.locked || more
		} else if len(body) > 0 {
			if number > 0 {
				p.stream[number] = len(p.streams)
			}
			p.streams = append(p.streams, pdfStream{dict, body, more})
		}
	}
	return p
}

// addObjects notes the objects in a part of the file, and returns the number of
// the last one. A later object with the same number replaces the earlier one.
func (p *pdfFile) addObjects(part []byte) (last int) {
	_, body, last := nextObject(part)
	for last > 0 {
		end, next, number := nextObject(body)
		p.add(last, body[:end])
		if number == 0 {
			break
		}
		body, last = next, number
	}
	return last
}

// nextObject finds "12 0 obj": where it starts, what follows, and its number.
// Without one, start is the end of the part.
func nextObject(part []byte) (start int, after []byte, number int) {
	for at := 0; ; {
		i := bytes.Index(part[at:], []byte("obj"))
		if i < 0 {
			return len(part), nil, 0
		}
		at += i + len("obj")
		if at < len(part) && isWord(part[at]) {
			continue
		}
		_, before, ok := lastNumber(part[:at-len("obj")], 5) // the generation
		if !ok {
			continue
		}
		if number, before, ok = lastNumber(before, 9); ok && number > 0 {
			return len(before), part[at:], number
		}
	}
}

// lastNumber reads a number with space behind it from the end.
func lastNumber(text []byte, digits int) (number int, before []byte, ok bool) {
	rest := bytes.TrimRight(text, pdfSpace)
	from := len(rest)
	for from > 0 && len(rest)-from < digits && rest[from-1] >= '0' && rest[from-1] <= '9' {
		from--
	}
	if len(rest) == len(text) || from == len(rest) {
		return 0, nil, false
	}
	number, _ = strconv.Atoi(string(rest[from:]))
	return number, rest[:from], true
}

func isWord(c byte) bool {
	return c == '_' || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}

func (p *pdfFile) add(number int, body []byte) {
	if !p.look(len(body)) { // packed objects may lie on top of each other
		return
	}
	if _, known := p.dicts[number]; known || len(p.dicts) < pdfObjectsMost {
		p.dicts[number] = body
		delete(p.stream, number)
	}
}

func (p *pdfFile) addPacked(dict, body []byte) {
	count, first := firstNumber(pdfCount, dict), firstNumber(pdfFirst, dict)
	if first <= 0 || first > len(body) {
		return
	}
	heads := bytes.Fields(body[:first])
	for i := 0; i < count && 2*i+1 < len(heads); i++ {
		number, _ := strconv.Atoi(string(heads[2*i]))
		from, _ := strconv.Atoi(string(heads[2*i+1]))
		to := len(body) - first
		if 2*i+3 < len(heads) {
			to, _ = strconv.Atoi(string(heads[2*i+3]))
		}
		if number > 0 && from >= 0 && from <= to && to <= len(body)-first {
			p.add(number, body[first+from:first+to])
		}
	}
}

func firstNumber(pattern *regexp.Regexp, data []byte) int {
	m := pattern.FindSubmatch(data)
	if m == nil {
		return 0
	}
	n, _ := strconv.Atoi(string(m[1]))
	return n
}

// value returns what stands behind a name in a dictionary, and the number of the
// object when it is one of its own. A reference is followed once.
func (p *pdfFile) value(dict []byte, name string) (value []byte, number int) {
	if !p.look(len(dict)) {
		return nil, 0
	}
	for rest := dict; ; {
		_, after, ok := bytes.Cut(rest, []byte(name))
		if !ok {
			return nil, 0
		}
		rest = after
		if len(after) == 0 || !bytes.ContainsRune([]byte(pdfSpace+"/<[("), rune(after[0])) {
			continue // the start of a longer name
		}
		after = bytes.TrimLeft(after, pdfSpace)
		if number, ok := reference(after); ok {
			return p.dicts[number], number
		}
		return balanced(after), 0
	}
}

// reference reads "12 0 R" at the start of a text.
func reference(text []byte) (number int, ok bool) {
	m := pdfReferenceFirst.FindSubmatch(text[:min(len(text), 64)])
	if m == nil {
		return 0, false
	}
	number, _ = strconv.Atoi(string(m[1]))
	return number, true
}

// balanced cuts a dictionary or list at its end.
func balanced(data []byte) []byte {
	depth := 0
	for i := 0; i < len(data); i++ {
		switch data[i] {
		case '<', '[':
			depth++
		case '>', ']':
			if depth--; depth <= 0 {
				return data[:i+1]
			}
		}
		if depth == 0 {
			return data[:min(len(data), 100)] // a number or name
		}
	}
	return data
}

// fonts returns the letter tables that a page or form names.
func (p *pdfFile) fonts(dict []byte) (found map[string]*pdfLetters) {
	var way []int
	for range 20 { // pages inherit them
		if resources, _ := p.value(dict, "/Resources"); resources != nil {
			found = p.fontsIn(p.value(resources, "/Font"))
			break
		}
		parent, number := p.value(dict, "/Parent")
		if parent == nil || slices.Contains(way, number) {
			break
		}
		if known, read := p.parents[number]; read {
			found = known
			break
		}
		if number > 0 {
			way = append(way, number)
		}
		dict = parent
	}
	for _, number := range way {
		p.parents[number] = found
	}
	return found
}

func (p *pdfFile) fontsIn(dict []byte, number int) map[string]*pdfLetters {
	if known, read := p.fontSet[number]; read {
		return known
	}
	found := map[string]*pdfLetters{}
	if p.look(patternWork * len(dict)) {
		for _, m := range pdfFontEntry.FindAllSubmatch(dict, 1000) {
			font, _ := strconv.Atoi(string(m[2]))
			found[string(m[1])] = p.fontLetters(font)
		}
	}
	if number > 0 {
		p.fontSet[number] = found
	}
	return found
}

func isPage(dict []byte) bool {
	for {
		_, after, ok := bytes.Cut(dict, []byte("/Type"))
		if !ok {
			return false
		}
		dict = after
		if rest, page := bytes.CutPrefix(bytes.TrimLeft(after, pdfSpace), []byte("/Page")); page && (len(rest) == 0 || !isWord(rest[0])) {
			return true
		}
	}
}

// pages calls read for the drawing instructions of each page and each form.
func (p *pdfFile) pages(read func(stream []byte, fonts map[string]*pdfLetters, cut bool)) {
	used := map[int]bool{}
	numbers := make([]int, 0, len(p.dicts))
	for number, dict := range p.dicts {
		if isPage(dict) {
			numbers = append(numbers, number)
		}
	}
	slices.Sort(numbers)
	for _, number := range numbers {
		dict := p.dicts[number]
		var whole []byte
		cut := false
		for _, part := range p.contents(dict) {
			if !used[part] {
				used[part] = true
				whole = append(append(whole, p.streams[part].data...), '\n')
				cut = cut || p.streams[part].cut
			}
		}
		if len(whole) > 0 {
			read(whole, p.fonts(dict), cut)
		}
	}
	for i, stream := range p.streams {
		if !used[i] {
			read(stream.data, p.fonts(stream.dict), stream.cut)
		}
	}
}

// contents lists the streams of a page: one, or a list that may itself be an
// object. A list that another page has used already holds nothing new.
func (p *pdfFile) contents(page []byte) (parts []int) {
	_, after, ok := bytes.Cut(page, []byte("/Contents"))
	if !ok {
		return nil
	}
	after = bytes.TrimLeft(after, pdfSpace)
	if number, ok := reference(after); ok {
		if at, found := p.stream[number]; found {
			return []int{at}
		}
		if p.lists[number] {
			return nil
		}
		p.lists[number] = true
		after = bytes.TrimLeft(p.dicts[number], pdfSpace)
	}
	if !bytes.HasPrefix(after, []byte("[")) {
		return nil
	}
	list := balanced(after)
	if !p.look(patternWork * len(list)) {
		return nil
	}
	for _, m := range pdfReference.FindAllSubmatch(list, 10000) {
		number, _ := strconv.Atoi(string(m[1]))
		if at, found := p.stream[number]; found {
			parts = append(parts, at)
		}
	}
	return parts
}

func (p *pdfFile) text() (string, bool) {
	var all strings.Builder
	whole := true
	p.pages(func(stream []byte, fonts map[string]*pdfLetters, cut bool) {
		if all.Len() > fileTextMost {
			whole = false
			return
		}
		page := readTextStream(stream, fonts)
		whole = whole && !page.cut && !(cut && page.visible != "")
		all.WriteString(strings.TrimSpace(page.visible) + "\n\n")
	})
	for _, font := range p.letters {
		whole = whole && (font == nil || !font.missed)
	}
	return strings.ToValidUTF8(strings.TrimSpace(all.String()), " "), whole && !p.locked
}

// pdfLetters says which letters the codes of a font stand for.
type pdfLetters struct {
	width  int // bytes of one code
	known  map[uint32]string
	secret bool // the file does not say it
	missed bool // text was met that could not be read
}

// fontLetters reads the table of a font. Without one, the codes of a simple
// font are letters already, and those of a large font are only numbers.
func (p *pdfFile) fontLetters(number int) *pdfLetters {
	if known, read := p.letters[number]; read {
		return known
	}
	font := p.dicts[number]
	var letters *pdfLetters
	if _, after, ok := bytes.Cut(font, []byte("/ToUnicode")); ok {
		if m := pdfReference.FindSubmatch(after[:min(len(after), 50)]); m != nil {
			table, _ := strconv.Atoi(string(m[1]))
			if at, found := p.stream[table]; found {
				if letters = p.tables[at]; letters == nil {
					letters = p.readLetters(p.streams[at].data)
					p.tables[at] = letters
				}
			}
		}
	}
	if letters == nil && bytes.Contains(font, []byte("/Type0")) {
		letters = &pdfLetters{width: 2, secret: true}
	}
	p.letters[number] = letters
	return letters
}

func (p *pdfFile) readLetters(table []byte) *pdfLetters {
	l := &pdfLetters{width: 1, known: map[uint32]string{}}
	p.locked = p.locked || len(table) > pdfTableMost
	tokens := tokenizePDFLine(string(table[:min(len(table), pdfTableMost)]))
	code := func(token string) uint32 {
		var n uint32
		for _, b := range []byte(decodePDFHexInStream(token)) {
			n = n<<8 | uint32(b)
		}
		return n
	}
	letter := func(token string) string {
		raw := decodePDFHexInStream(token)
		if len(raw) == 1 {
			return string(rune(raw[0]))
		}
		return decodeUTF16([]byte(raw), binary.BigEndian)
	}
	add := func(code uint32, text string) {
		p.entries++
		if len(text) <= 64 {
			l.known[code] = text
		}
	}
	mode := ""
	for i := 0; i < len(tokens); i++ {
		if p.entries >= pdfLettersMost {
			p.locked = true
			break
		}
		switch token := tokens[i]; {
		case token == "begincodespacerange" && i+1 < len(tokens):
			l.width = max(1, min(4, len(strings.Trim(tokens[i+1], "<> "))/2))
		case token == "beginbfchar" || token == "beginbfrange":
			mode = token
		case strings.HasPrefix(token, "end"):
			mode = ""
		case mode == "beginbfchar" && i+1 < len(tokens):
			add(code(token), letter(tokens[i+1]))
			i++
		case mode == "beginbfrange" && i+2 < len(tokens):
			from, to, target := code(token), code(tokens[i+1]), tokens[i+2]
			i += 2
			if to < from || to-from > 1<<16 {
				continue
			}
			// The offset is counted, not the code: the last code can be the largest
			// number that there is.
			if strings.HasPrefix(target, "[") {
				for at, item := range tokenizePDFLine(strings.Trim(target, "[]")) {
					if at > int(to-from) || p.entries >= pdfLettersMost {
						break
					}
					add(from+uint32(at), letter(item))
				}
				continue
			}
			first := []rune(letter(target))
			if len(first) == 0 || len(first) > 16 {
				continue
			}
			for at := range to - from + 1 {
				if p.entries >= pdfLettersMost {
					break
				}
				add(from+at, string(first[:len(first)-1])+string(first[len(first)-1]+rune(at)))
			}
		}
	}
	return l
}

func (l *pdfLetters) text(raw string) string {
	if l == nil {
		return raw
	}
	if l.secret {
		l.missed = l.missed || raw != ""
		return ""
	}
	var b strings.Builder
	for i := 0; i+l.width <= len(raw); i += l.width {
		var code uint32
		for _, c := range []byte(raw[i : i+l.width]) {
			code = code<<8 | uint32(c)
		}
		if b.Len() > fileTextMost { // one code can stand for many letters
			l.missed = true
			break
		}
		text, known := l.known[code]
		if !known && l.width == 1 && raw[i] >= ' ' && raw[i] < utf8.RuneSelf {
			text = raw[i : i+1]
		}
		b.WriteString(text)
	}
	return b.String()
}

// ─── Office ──────────────────────────────────────────────────────────────────

// officeParts are the files with the text of Word, PowerPoint, Excel and
// OpenDocument files.
var officeParts = regexp.MustCompile(`^(word/(document|comments|footnotes|endnotes|header\d*|footer\d*)|ppt/(slides|notesSlides|comments)/[^/]+|xl/(sharedStrings|comments\d*)|xl/worksheets/[^/]+|content)\.xml$`)

func officeFileText(data []byte) (string, bool) {
	archive, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return "", false
	}
	var all strings.Builder
	left, whole, parts := maxInflated, true, 0
	for _, file := range archive.File {
		if !officeParts.MatchString(file.Name) {
			continue
		}
		if parts++; parts > officeFileMost {
			whole = false
			break
		}
		r, err := file.Open()
		if err != nil {
			whole = false // for example with a password
			continue
		}
		raw, err := io.ReadAll(io.LimitReader(r, int64(left)))
		_ = r.Close()
		whole = whole && err == nil
		all.WriteString(xmlText(raw, file.Name == "content.xml") + "\n")
		if left -= len(raw); left <= 0 || all.Len() > fileTextMost {
			whole = false
			break
		}
	}
	return strings.ToValidUTF8(strings.TrimSpace(all.String()), " "), whole
}

// xmlText takes the text out of the elements that hold text, or out of all.
func xmlText(raw []byte, all bool) string {
	var b strings.Builder
	inside := all
	for len(raw) > 0 {
		text, rest, found := bytes.Cut(raw, []byte("<"))
		if inside {
			b.Write(text)
		}
		if !found {
			break
		}
		tag, after, closed := bytes.Cut(rest, []byte(">"))
		if !closed {
			break
		}
		raw = after
		name := tag
		if i := bytes.IndexAny(name, " \t\r\n"); i >= 0 {
			name = name[:i]
		}
		name, closing := bytes.CutPrefix(bytes.TrimSuffix(name, []byte("/")), []byte("/"))
		// w:t, a:t or x:t: each file may choose what stands before the colon.
		switch string(name[bytes.LastIndexByte(name, ':')+1:]) {
		case "t":
			inside = all || !closing && !bytes.HasSuffix(tag, []byte("/"))
		case "p", "si", "c", "h":
			if closing {
				b.WriteByte('\n')
			}
		case "br", "line-break":
			b.WriteByte('\n')
		case "tab", "s":
			b.WriteByte(' ')
		}
	}
	return html.UnescapeString(b.String())
}
