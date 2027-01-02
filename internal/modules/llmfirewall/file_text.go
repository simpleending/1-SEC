package llmfirewall

import (
	"archive/zip"
	"bytes"
	"encoding/binary"
	"html"
	"io"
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
	pdfLettersMost = 500_000 // entries of all letter tables of one file
)

// fileText returns the text of a file. It is not whole when a limit was met or
// when a part cannot be read.
func fileText(data []byte) (text string, whole bool) {
	switch {
	case isPDF(data):
		return readPDF(data).text()
	case bytes.HasPrefix(data, []byte("PK\x03\x04")):
		return officeFileText(data)
	case len(data) <= fileTextMost && utf8.Valid(data) && bytes.IndexByte(data, 0) < 0:
		return string(data), true // notes, tables and web pages
	}
	return "", true
}

// Readers accept some bytes before the header.
func isPDF(data []byte) bool { return bytes.Contains(data[:min(len(data), 1024)], []byte("%PDF-")) }

// ─── PDF ─────────────────────────────────────────────────────────────────────

var (
	pdfObjectStart = regexp.MustCompile(`(\d{1,9})\s+\d{1,5}\s+obj\b`)
	pdfReference   = regexp.MustCompile(`(\d{1,9})\s+\d{1,5}\s+R\b`)
	pdfFontEntry   = regexp.MustCompile(`/([^\s/<>\[\]()]+)\s+(\d{1,9})\s+\d{1,5}\s+R\b`)
	pdfPage        = regexp.MustCompile(`/Type\s*/Page\b`)
	pdfCount       = regexp.MustCompile(`/N\s+(\d{1,7})`)
	pdfFirst       = regexp.MustCompile(`/First\s+(\d{1,9})`)
)

// pdfFile holds the parts of a PDF.
type pdfFile struct {
	objects []byte         // everything outside streams
	streams []pdfStream    // without pictures, fonts and packed objects
	dicts   map[int][]byte // objects by number
	stream  map[int]int    // objects that have one of the streams

	locked  bool // it needs a password or has more than is read
	letters map[int]*pdfLetters
	entries int // in letters
}

type pdfStream struct {
	dict []byte
	data []byte
}

// readPDF separates the objects of a PDF from its unpacked content streams.
// Newer files pack the objects themselves into a stream, and those are unpacked
// and added to the objects. Picture and font streams are skipped.
func readPDF(data []byte) *pdfFile {
	p := &pdfFile{dicts: map[int][]byte{}, stream: map[int]int{}, letters: map[int]*pdfLetters{}}
	p.locked = bytes.Contains(data, []byte("/Encrypt"))
	left := maxInflated
	for {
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
		if has("/FlateDecode") || has("/Fl ") {
			if body = inflate(body, &left); left <= 0 {
				p.locked = true
				p.objects = append(p.objects, data...)
				return p
			}
		}
		if has("/ObjStm") {
			p.objects = append(append(p.objects, '\n'), body...)
			p.addPacked(dict, body)
		} else if len(body) > 0 {
			if number > 0 {
				p.stream[number] = len(p.streams)
			}
			p.streams = append(p.streams, pdfStream{dict, body})
		}
	}
	return p
}

// addObjects notes the objects in a part of the file, and returns the number of
// the last one. A later object with the same number replaces the earlier one.
func (p *pdfFile) addObjects(part []byte) (last int) {
	starts := pdfObjectStart.FindAllSubmatchIndex(part, pdfObjectsMost)
	for i, at := range starts {
		end := len(part)
		if i+1 < len(starts) {
			end = starts[i+1][0]
		}
		last, _ = strconv.Atoi(string(part[at[2]:at[3]]))
		p.add(last, part[at[1]:end])
	}
	return last
}

func (p *pdfFile) add(number int, body []byte) {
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

// value returns what stands behind a name in a dictionary. A reference is
// followed once.
func (p *pdfFile) value(dict []byte, name string) []byte {
	for rest := dict; ; {
		_, after, ok := bytes.Cut(rest, []byte(name))
		if !ok {
			return nil
		}
		rest = after
		if len(after) == 0 || !bytes.ContainsRune([]byte(" \t\r\n\x00\f/<[("), rune(after[0])) {
			continue // the start of a longer name
		}
		after = bytes.TrimLeft(after, " \t\r\n\x00\f")
		if at := pdfReference.FindSubmatchIndex(after); at != nil && at[0] == 0 {
			number, _ := strconv.Atoi(string(after[at[2]:at[3]]))
			return p.dicts[number]
		}
		return balanced(after)
	}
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
func (p *pdfFile) fonts(dict []byte) map[string]*pdfLetters {
	var resources []byte
	for range 20 { // pages inherit them
		if resources = p.value(dict, "/Resources"); resources != nil {
			break
		}
		if dict = p.value(dict, "/Parent"); dict == nil {
			return nil
		}
	}
	found := map[string]*pdfLetters{}
	for _, m := range pdfFontEntry.FindAllSubmatch(p.value(resources, "/Font"), 1000) {
		number, _ := strconv.Atoi(string(m[2]))
		found[string(m[1])] = p.fontLetters(number)
	}
	return found
}

// pages calls read for the drawing instructions of each page and each form.
func (p *pdfFile) pages(read func(stream []byte, fonts map[string]*pdfLetters)) {
	used := map[int]bool{}
	numbers := make([]int, 0, len(p.dicts))
	for number, dict := range p.dicts {
		if pdfPage.Match(dict) {
			numbers = append(numbers, number)
		}
	}
	slices.Sort(numbers)
	for _, number := range numbers {
		dict := p.dicts[number]
		var whole []byte
		for _, part := range p.contents(dict) {
			if !used[part] {
				used[part] = true
				whole = append(append(whole, p.streams[part].data...), '\n')
			}
		}
		if len(whole) > 0 {
			read(whole, p.fonts(dict))
		}
	}
	for i, stream := range p.streams {
		if !used[i] {
			read(stream.data, p.fonts(stream.dict))
		}
	}
}

// contents lists the streams of a page: one, or a list that may itself be an object.
func (p *pdfFile) contents(page []byte) (parts []int) {
	_, after, ok := bytes.Cut(page, []byte("/Contents"))
	if !ok {
		return nil
	}
	after = bytes.TrimLeft(after, " \t\r\n\x00\f")
	if !bytes.HasPrefix(after, []byte("[")) {
		m := pdfReference.FindSubmatchIndex(after)
		if m == nil || m[0] != 0 {
			return nil
		}
		number, _ := strconv.Atoi(string(after[m[2]:m[3]]))
		if at, found := p.stream[number]; found {
			return []int{at}
		}
		if after = bytes.TrimLeft(p.dicts[number], " \t\r\n\x00\f"); !bytes.HasPrefix(after, []byte("[")) {
			return nil
		}
	}
	for _, m := range pdfReference.FindAllSubmatch(balanced(after), 10000) {
		number, _ := strconv.Atoi(string(m[1]))
		if at, found := p.stream[number]; found {
			parts = append(parts, at)
		}
	}
	return parts
}

func (p *pdfFile) text() (string, bool) {
	var all strings.Builder
	whole := !p.locked
	p.pages(func(stream []byte, fonts map[string]*pdfLetters) {
		if all.Len() > fileTextMost {
			whole = false
			return
		}
		text, unknown := readTextStream(stream, fonts).visible, false
		for _, font := range fonts {
			unknown = unknown || font != nil && font.missed
		}
		whole = whole && !unknown
		all.WriteString(strings.TrimSpace(text) + "\n\n")
	})
	return strings.ToValidUTF8(strings.TrimSpace(all.String()), " "), whole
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
				letters = p.readLetters(p.streams[at].data)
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
	tokens := tokenizePDFLine(string(table))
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
		if p.entries < pdfLettersMost && len(text) <= 64 {
			p.entries++
			l.known[code] = text
		}
	}
	mode := ""
	for i := 0; i < len(tokens); i++ {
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
			if strings.HasPrefix(target, "[") {
				for at, item := range tokenizePDFLine(strings.Trim(target, "[]")) {
					if c := from + uint32(at); c <= to {
						add(c, letter(item))
					}
				}
				continue
			}
			first := []rune(letter(target))
			if len(first) == 0 {
				continue
			}
			for c := from; c <= to; c++ {
				add(c, string(first[:len(first)-1])+string(first[len(first)-1]+rune(c-from)))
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
	left, whole := maxInflated, true
	for _, file := range archive.File {
		if !officeParts.MatchString(file.Name) {
			continue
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
		name := string(tag[:min(len(tag), 40)])
		if i := strings.IndexAny(name, " \t\r\n"); i >= 0 {
			name = name[:i]
		}
		switch strings.TrimSuffix(name, "/") {
		case "w:t", "a:t", "t":
			inside = all || !bytes.HasSuffix(tag, []byte("/"))
		case "/w:t", "/a:t", "/t":
			inside = all
		case "/w:p", "/a:p", "/si", "/c", "/text:p", "/text:h", "w:br", "a:br", "text:line-break":
			b.WriteByte('\n')
		case "w:tab", "text:tab", "text:s":
			b.WriteByte(' ')
		}
	}
	return html.UnescapeString(b.String())
}
