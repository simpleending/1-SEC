package deepfake

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/flate"
	"compress/gzip"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"path"
	"regexp"
	"slices"
	"strings"
	"unicode/utf16"

	"github.com/1sec-project/1sec/internal/core"
)

// What a look into a file of a message finds. Nothing is run or stored.
const (
	fileDisguised = "disguised_program"  // a program with the name of a document
	fileProgram   = "program"            // a program, script or disk image
	fileScript    = "script"             // a .js file, which developers send too
	fileDeep      = "program_among_many" // a program in an archive with many files
	fileLocked    = "locked"             // needs a password
	fileUnknown   = "not_looked_into"    // too large, too deep, damaged or another kind of archive
	fileMacros    = "macros"
	fileTemplate  = "outside_template" // loads a template from another computer
	fileBuilds    = "page_builds_file"
	fileHidden    = "page_hides_code"
	filePassword  = "page_asks_password"
	fileForwards  = "page_forwards"
	fileDrawing   = "drawing_with_code"
)

const (
	maxZipEntries = 5000
	maxPeeked     = 200      // files of an archive whose first bytes are read
	maxUnpacked   = 32 << 20 // all unpacked bytes of one message
	maxUnpackFile = 8 << 20
	maxNested     = 2
	fewFiles      = 10 // an archive that carries one program has hardly more
	maxPageText   = 1 << 20
	maxJudged     = 4 << 20 // text of one message that is searched for code
	maxFileName   = 1000    // letters at the end of a name, which hold the ending
)

var (
	programEnding = regexp.MustCompile(`(?i)\.(exe|scr|pif|cpl|msi|msix|lnk|hta|jse|vbs|vbe|wsf|wsh|bat|cmd|ps1|jar|chm|xll|reg|iso|img|vhdx?|library-ms|search-ms|appref-ms|application|apk)$`)
	documentName  = regexp.MustCompile(`(?i)\.(pdf|docx?|xlsx?|pptx?|txt|rtf|csv|jpe?g|png|gif|mp[34]|html?)([ _.]*$|[ _]*\.[a-z0-9-]{2,12}$)`)
	pageName      = regexp.MustCompile(`(?i)\.(s?html?|xhtml|mht(ml)?)$`)
	otherArchive  = regexp.MustCompile(`(?i)\.(rar|7z|cab|ace|arj|xz|bz2|zst|lzh|z)$`)

	lnkStart = []byte("L\x00\x00\x00\x01\x14\x02\x00\x00\x00\x00\x00\xC0\x00\x00\x00\x00\x00\x00\x46")
	oleStart = []byte("\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1")

	pageMakes    = regexp.MustCompile(`(?i)\bnew\s+(Blob|File)\b|\bcreateObjectURL\b|\bmsSave(OrOpen)?Blob\b|\bdata:application/`)
	pageUnpacks  = regexp.MustCompile(`(?i)\batob\b|\bfromCharCode\b|\bUint8Array\b|\bdata:application/[\w.+-]+;base64`)
	pageSaves    = regexp.MustCompile(`(?i)\.click\s*\(|\bdownload\b|\bmsSave(OrOpen)?Blob\b|\bsaveAs\b`)
	pageHides    = regexp.MustCompile(`(?i)\b(eval|document\s*\.\s*write(ln)?|Function|setTimeout)\s*\(\s*(window\s*\.\s*)?(unescape|atob|decodeURIComponent|String\s*\.\s*fromCharCode)\s*\(|\binnerHTML\s*=\s*(window\s*\.\s*)?(unescape|atob)\s*\(`)
	tagPassword  = regexp.MustCompile(`(?is)^<input\b.*\btype\s*=\s*\\?["']?password\b`)
	tagForwards  = regexp.MustCompile(`(?is)^<meta\b.*http-equiv\s*=\s*["']?refresh\b.*url\s*=\s*["']?https?:`)
	pageForwards = regexp.MustCompile(`(?i)\blocation(\s*\.\s*href)?\s*=\s*["'` + "`" + `]https?:|\blocation\s*\.\s*(replace|assign)\s*\(`)
	drawingCode  = regexp.MustCompile(`(?i)<(\w+:)?script\b|<(\w+:)?foreignObject\b|\bon(load|error|click|begin)\s*=|\b(xlink:)?href\s*=\s*["']\s*(javascript|data:text/html)`)
	rtfTemplate  = regexp.MustCompile(`(?i)\{\\\*\\template\s+(https?:|\\\\\\\\)`)
	outsideRel   = regexp.MustCompile(`(?i)<Relationship\b[^>]*>`)
	outsideRef   = regexp.MustCompile(`(?i)\bTarget\s*=\s*["'](https?:|file:/{2,5}[^/"'c-z]|\\\\)`)
	badShortcut  = regexp.MustCompile(`(?i)(^|\n)\s*URL\s*=\s*(file:|\\\\)`)
)

type inspector struct {
	found  []string
	left   int64 // bytes that may still be unpacked
	judged *int  // letters that may still be searched
}

// FileInspector looks into the files of one message. They share the limits, so
// that many small archives cannot keep the engine busy.
type FileInspector struct {
	used   int64
	judged int
}

// Look returns what it found in one file, and whether it saw all of it.
func (f *FileInspector) Look(name, kind string, data []byte) (found []any, complete bool) {
	judged := maxJudged - f.judged
	in := &inspector{left: maxUnpacked - f.used, judged: &judged}
	in.file(name, kind, data, 0)
	f.used, f.judged = maxUnpacked-in.left, maxJudged-judged
	for _, what := range in.found {
		found = append(found, what)
	}
	return found, !slices.Contains(in.found, fileUnknown) && !slices.Contains(in.found, fileLocked)
}

func (in *inspector) add(what string) {
	if !slices.Contains(in.found, what) {
		in.found = append(in.found, what)
	}
}

func isProgram(data []byte) bool {
	if bytes.HasPrefix(data, lnkStart) || bytes.HasPrefix(data, []byte("\x7FELF")) ||
		bytes.HasPrefix(data, []byte("\xCF\xFA\xED\xFE")) || bytes.HasPrefix(data, []byte("\xFE\xED\xFA\xCF")) {
		return true
	}
	if len(data) < 64 || string(data[:2]) != "MZ" {
		return false
	}
	at := int64(binary.LittleEndian.Uint32(data[60:]))
	if at+2 > int64(len(data)) {
		return at < 4096 // only the first bytes were read
	}
	return string(data[at:at+2]) == "PE"
}

// fileName drops folders and what Windows ignores at the end of a name.
func fileName(name string) string {
	name = name[max(0, len(name)-maxFileName):]
	return strings.TrimRight(path.Base(strings.ReplaceAll(name, `\`, "/")), " .\x00\t")
}

func (in *inspector) program(name string, start []byte) bool {
	base := fileName(name)
	byName, byContent := programEnding.MatchString(base), isProgram(start)
	switch {
	case disguised.MatchString(base), byContent && !byName && documentName.MatchString(base):
		in.add(fileDisguised)
	case byName, byContent:
		in.add(fileProgram)
	case strings.HasSuffix(strings.ToLower(base), ".js"):
		in.add(fileScript)
	default:
		return false
	}
	return true
}

func (in *inspector) file(name, kind string, data []byte, depth int) {
	base, kind := fileName(name), strings.ToLower(kind)
	lower := strings.ToLower(base)
	switch {
	case in.program(name, data):
	case bytes.HasPrefix(data, []byte("PK\x03\x04")), bytes.HasPrefix(data, []byte("PK\x05\x06")), strings.HasSuffix(lower, ".zip"):
		in.zip(data, depth)
	case bytes.HasPrefix(data, []byte("\x1F\x8B")):
		in.gzip(base, data, depth)
	case bytes.HasPrefix(data, oleStart):
		// Names of the parts of an old Office file are UTF-16.
		if bytes.Contains(data, wide("_VBA_PROJECT")) {
			in.add(fileMacros)
		}
		if bytes.Contains(data, wide("EncryptedPackage")) {
			in.add(fileLocked)
		}
	case bytes.HasPrefix(data, []byte(`{\rt`)):
		if rtfTemplate.Match(in.text(data)) {
			in.add(fileTemplate)
		}
	case strings.HasSuffix(lower, ".url"):
		if badShortcut.Match(in.text(data)) {
			in.add(fileProgram)
		}
	case strings.HasSuffix(lower, ".svg"), strings.Contains(kind, "svg"):
		if drawingCode.Match(in.text(data)) {
			in.add(fileDrawing)
		}
	case strings.HasSuffix(lower, ".svgz"), otherArchive.MatchString(base), bytes.HasPrefix(data, []byte("Rar!")), bytes.HasPrefix(data, []byte("7z\xBC\xAF")):
		in.add(fileUnknown)
	case pageName.MatchString(base), strings.Contains(kind, "html"), looksLikePage(data):
		in.page(in.text(data))
	}
}

func looksLikePage(data []byte) bool {
	start := strings.ToLower(string(bytes.TrimLeft(narrow(data[:min(len(data), 512)]), "\xEF\xBB\xBF \t\r\n")))
	return strings.HasPrefix(start, "<!doctype html") || strings.HasPrefix(start, "<html") || strings.HasPrefix(start, "<script")
}

func (in *inspector) page(text []byte) {
	if pageMakes.Match(text) && pageUnpacks.Match(text) && pageSaves.Match(text) {
		in.add(fileBuilds)
	}
	if pageHides.Match(text) {
		in.add(fileHidden)
	}
	if hasTag(text, "<input", tagPassword) {
		in.add(filePassword)
	}
	// A page with text of its own may move on; a page that does nothing else
	// exists to hide where it leads.
	if len(text) < 16<<10 && (hasTag(text, "<meta", tagForwards) || pageForwards.Match(text)) {
		in.add(fileForwards)
	}
}

func (in *inspector) zip(data []byte, depth int) {
	if bytes.Count(data, []byte("PK\x01\x02")) > maxZipEntries {
		in.add(fileUnknown)
		return
	}
	archive, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil && !errors.Is(err, zip.ErrInsecurePath) || archive == nil {
		in.add(fileUnknown)
		return
	}
	office := false
	files := 0
	for _, f := range archive.File {
		office = office || strings.EqualFold(f.Name, "[Content_Types].xml")
		if !strings.HasSuffix(f.Name, "/") {
			files++
		}
	}
	// A packed file can be long and hold nothing, so its packed bytes count too.
	inner := &inspector{left: in.left, judged: in.judged}
	archive.RegisterDecompressor(zip.Deflate, func(r io.Reader) io.ReadCloser { return flate.NewReader(&packedBytes{r, inner}) })
	for i, f := range archive.File {
		name := strings.ToLower(f.Name)
		if strings.HasSuffix(name, "/") {
			continue
		}
		if f.Flags&1 != 0 {
			in.add(fileLocked)
			inner.program(f.Name, nil)
			continue
		}
		if office {
			if strings.HasSuffix(name, "vbaproject.bin") {
				in.add(fileMacros)
			} else if name == "[content_types].xml" && bytes.Contains(bytes.ToLower(inner.unpack(f, maxUnpackFile)), []byte("vbaproject")) {
				in.add(fileMacros)
			} else if strings.HasSuffix(name, ".rels") && loadsTemplate(inner.text(inner.unpack(f, 1<<20))) {
				in.add(fileTemplate)
			}
			continue
		}
		var start []byte
		if i < maxPeeked {
			start = inner.unpack(f, 512)
		}
		if inner.program(f.Name, start) {
			continue
		}
		page := pageName.MatchString(fileName(name)) || strings.HasSuffix(name, ".svg")
		nested := bytes.HasPrefix(start, []byte("PK\x03\x04")) || bytes.HasPrefix(start, []byte("\x1F\x8B")) || bytes.HasPrefix(start, oleStart) || otherArchive.MatchString(name)
		switch {
		case !page && !nested, page && files > fewFiles: // a saved web site
		case depth+1 >= maxNested || f.UncompressedSize64 > maxUnpackFile:
			in.add(fileUnknown)
		default:
			inner.file(f.Name, "", inner.unpack(f, maxUnpackFile), depth+1)
		}
	}
	in.left = inner.left
	for _, what := range inner.found {
		// Among many files a program is part of a product, and scripts are its source.
		if files > fewFiles && what == fileProgram {
			what = fileDeep
		} else if files > fewFiles && what == fileScript {
			continue
		}
		in.add(what)
	}
}

func loadsTemplate(rels []byte) bool {
	for _, rel := range outsideRel.FindAll(rels, 2000) {
		if bytes.Contains(bytes.ToLower(rel), []byte("/attachedtemplate")) && outsideRef.Match(rel) {
			return true
		}
	}
	return false
}

type packedBytes struct {
	r  io.Reader
	in *inspector
}

func (p *packedBytes) Read(b []byte) (int, error) {
	if p.in.left <= 0 {
		return 0, errors.New("the limit for this message is used up")
	}
	n, err := p.r.Read(b)
	p.in.left = max(0, p.in.left-int64(n))
	return n, err
}

// unpack reads the start of a file in an archive, and never more than is left.
func (in *inspector) unpack(f *zip.File, most int64) []byte {
	r, err := f.Open()
	if err != nil {
		in.add(fileUnknown)
		return nil
	}
	defer r.Close()
	return in.read(r, most)
}

func (in *inspector) read(r io.Reader, most int64) []byte {
	if in.left <= 0 {
		in.add(fileUnknown)
		return nil
	}
	data, err := io.ReadAll(io.LimitReader(r, min(most, in.left)))
	in.left = max(0, in.left-int64(len(data)))
	if err != nil {
		in.add(fileUnknown)
	}
	return data
}

func (in *inspector) gzip(name string, data []byte, depth int) {
	r, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil || depth+1 >= maxNested {
		in.add(fileUnknown)
		return
	}
	raw := in.read(r, maxUnpackFile)
	if len(raw) == maxUnpackFile {
		in.add(fileUnknown)
	}
	if len(raw) < 262 || string(raw[257:262]) != "ustar" {
		if r.Name != "" {
			name = r.Name
		}
		in.file(strings.TrimSuffix(strings.TrimSuffix(name, ".gz"), ".GZ"), "", raw, depth+1)
		return
	}
	archive := tar.NewReader(bytes.NewReader(raw))
	inner := &inspector{judged: in.judged}
	files := 0
	for ; files < maxZipEntries; files++ {
		h, err := archive.Next()
		if err != nil {
			break
		}
		start := make([]byte, 512)
		n, _ := io.ReadFull(archive, start)
		inner.program(h.Name, start[:n])
	}
	for _, what := range inner.found {
		if files > fewFiles && what != fileDisguised {
			what = fileDeep
		}
		in.add(what)
	}
}

// hasTag judges each tag that starts with the given lower-case letters once, so
// that a page full of unfinished tags costs no more than any other.
func hasTag(text []byte, start string, tag *regexp.Regexp) bool {
	for {
		at := bytes.IndexByte(text, '<')
		if at < 0 {
			return false
		}
		text = text[at:]
		if len(text) < len(start) || !strings.EqualFold(string(text[:len(start)]), start) {
			text = text[1:]
			continue
		}
		end := bytes.IndexByte(text, '>')
		if end < 0 {
			end = len(text)
		}
		if tag.Match(text[:end]) {
			return true
		}
		text = text[end:]
	}
}

// text returns the part of a file that is searched for code.
func (in *inspector) text(data []byte) []byte {
	data = narrow(ends(data))
	if len(data) > *in.judged {
		in.add(fileUnknown)
		data = data[:max(*in.judged, 0)]
	}
	*in.judged -= len(data)
	return data
}

// ends returns the text that is judged: the start and the end of a long file.
func ends(data []byte) []byte {
	if len(data) <= 2*maxPageText {
		return data
	}
	return append(bytes.Clone(data[:maxPageText]), data[len(data)-maxPageText:]...)
}

func wide(text string) []byte {
	var out []byte
	for _, c := range text {
		out = append(out, byte(c), 0) // #nosec G115 -- plain letters
	}
	return out
}

// narrow turns UTF-16 into UTF-8, so that it hides nothing.
func narrow(data []byte) []byte {
	var order binary.ByteOrder
	switch {
	case bytes.HasPrefix(data, []byte("\xFF\xFE")):
		order = binary.LittleEndian
	case bytes.HasPrefix(data, []byte("\xFE\xFF")):
		order = binary.BigEndian
	default:
		return data
	}
	units := make([]uint16, 0, len(data)/2)
	for i := 2; i+1 < len(data); i += 2 {
		units = append(units, order.Uint16(data[i:]))
	}
	return []byte(string(utf16.Decode(units)))
}

var (
	enableIt = regexp.MustCompile(`(?i)\b(enable|allow|activate|turn\s+on)\s+(the\s+)?(content|editing|macros?)\b|\b(makros?|inhalte?)\s+(\pL+\s+)?(aktivieren|zulassen)|\b(bearbeitung|inhalt)\s+aktivieren|\bactiver\s+(le\s+contenu|les\s+macros)|\bhabilitar\s+(el\s+|o\s+)?(contenido|conteúdo|(las\s+|as\s+)?macros)|\babilita\s+(il\s+)?(contenuto|macro)`)

	fileWords = map[string]string{
		fileDisguised: "is or contains a program that is named to look like a document",
		fileProgram:   "is or contains a program, a script or a disk image",
		fileScript:    "is or contains a script that Windows runs with a double click",
		fileDeep:      "is an archive with many files, and some are programs",
		fileMacros:    "is an Office document with macros, which are programs",
		fileTemplate:  "is a document that loads a part of itself from another computer, where macros can wait",
		fileBuilds:    "is a web page that puts a file together on the reader's computer, past the mail filter",
		fileHidden:    "is a web page that hides its own code",
		filePassword:  "is a web page that asks for a password",
		fileForwards:  "is a web page that only leads to another site",
		fileDrawing:   "is a drawing that runs code",
	}
	// From most to least serious.
	fileOrder = []string{fileDisguised, fileBuilds, fileHidden, fileDrawing, filePassword, fileMacros, fileTemplate, fileProgram, fileForwards, fileScript, fileDeep}
)

// checkFiles reports the worst file of a message, by what the reader of the
// mail saw inside. It returns true when it said something, so that the rules
// that know only the names do not repeat it.
func (s *Shield) checkFiles(event *core.SecurityEvent, text string) bool {
	files, _ := event.Details["attachment_details"].([]any)
	worst, name, locked, more := len(fileOrder), "", false, 0
	for _, entry := range files[:min(len(files), maxAttachments)] {
		file, _ := entry.(map[string]any)
		here := len(fileOrder)
		findings, _ := file["findings"].([]any)
		for _, entry := range findings[:min(len(findings), 20)] {
			what, _ := entry.(string)
			locked = locked || what == fileLocked
			if i := slices.Index(fileOrder, what); i >= 0 {
				here = min(here, i)
			}
		}
		if here == len(fileOrder) {
			continue
		}
		more++
		if here < worst {
			worst = here
			name, _ = file["name"].(string)
		}
	}
	if worst == len(fileOrder) {
		return false
	}

	from := messageOrigin(event)
	_, address := mailSender(event)
	days, _ := s.book.contact(address, true)
	known := from.proven && (from.inside || days > 0) && !isFreeMail(from.domain)
	what := fileOrder[worst]
	severity, title, kind := core.SeverityMedium, "Attachment That Needs A Look", "risky_attachment"
	switch what {
	case fileDisguised:
		severity, title, kind = core.SeverityHigh, "Disguised Or Locked Program In A Message", "disguised_attachment"
	case fileDeep:
		severity = core.SeverityLow
	case fileDrawing:
		title, kind = "Picture File That Can Open A Web Page", "svg_attachment"
	}
	why := ""
	switch {
	case locked && passwordGiven.MatchString(text) && (what == fileDisguised || what == fileProgram || what == fileScript):
		severity, title, kind = core.SeverityHigh, "Disguised Or Locked Program In A Message", "disguised_attachment"
		if what == fileDisguised {
			severity = core.SeverityCritical
		}
		why = " It is locked, and the password stands in the message, so that mail filters cannot look inside."
	case (what == fileMacros || what == fileTemplate) && enableIt.MatchString(text):
		severity = core.SeverityHigh
		why = " The message asks the reader to switch off the protection against macros."
	case known && what != fileDisguised:
		severity = core.SeverityLow
	case from.forged && severity == core.SeverityMedium:
		severity = core.SeverityHigh
		why = " The check of the sender failed."
	}
	if more > 1 {
		why += fmt.Sprintf(" %d files of this message need a look.", more)
	}
	s.raiseFraud(event, kind == "disguised_attachment" && (what == fileDisguised || !known), severity, title,
		fmt.Sprintf("The file %q in a message from %s %s.%s Do not open it before the sender confirmed it in another way. MITRE ATT&CK T1566.001, T1204.002.",
			core.PlainText(name, 100), shownSender(event), fileWords[what], why),
		kind)
	return true
}
