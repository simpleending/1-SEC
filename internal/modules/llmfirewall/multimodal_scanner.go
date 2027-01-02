package llmfirewall

import (
	"archive/zip"
	"bytes"
	"compress/flate"
	"compress/zlib"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"iter"
	"math"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/1sec-project/1sec/internal/core"
)

// ─── Multimodal Prompt Injection Scanner ─────────────────────────────────────
//
// Finds instructions to a model that a person would not see in a file.
// No OCR, no ML, no external dependencies: it reads the structure of the file.
//
// Pictures:  EXIF, PNG text chunks, JPEG and GIF comments, XMP
// Web pages: text hidden with CSS, attributes, comments or invisible characters
// PDF:       invisible, tiny or white text, document properties, scripts
// Office:    hidden, tiny or white text in Word and PowerPoint files, properties
//
// Ref: PhantomLint (Melbourne 2025), OWASP multimodal injection advisory (Nov 2024),
//      Undercode image-based injection research (Feb 2026).

// MultimodalDetection represents a finding from the multimodal scanner.
type MultimodalDetection struct {
	Layer       string        // "image_metadata", "html_hidden", "pdf_hidden", "office_hidden"
	Technique   string        // specific hiding technique detected
	Content     string        // the suspicious content found
	Severity    core.Severity // severity of the finding
	Description string        // human-readable description
}

// ScanMultimodal runs every layer that fits the data.
// rawData is the raw bytes of the file/content.
// textContent is any already-extracted text representation (HTML source, etc.).
// contentType hints at the format ("image/png", "application/pdf", "text/html", "").
// Pictures, PDF and Office files are recognised by their first bytes, so a
// wrong or missing contentType does not hide them.
func ScanMultimodal(rawData []byte, textContent string, contentType string) []MultimodalDetection {
	detections, _ := scanFile(rawData, textContent, contentType)
	return detections
}

// scanFile also says whether everything was read.
func scanFile(rawData []byte, textContent string, contentType string) (detections []MultimodalDetection, whole bool) {
	ct := strings.ToLower(contentType)
	markup := ct == "" || strings.Contains(ct, "html") || strings.Contains(ct, "xml") || strings.Contains(ct, "text")

	s := newFileScan()
	detections = s.scanImageMetadata(rawData)
	detections = append(detections, s.scanPDFHiddenText(rawData)...)
	detections = append(detections, s.scanOfficeHiddenText(rawData)...)
	if textContent == "" && markup && utf8.Valid(rawData) {
		textContent = string(rawData)
		if isPDF(rawData) { // its own reader reads all of it
			textContent = textContent[:min(len(textContent), pageMost)]
		}
	}
	if textContent != "" && markup {
		detections = append(detections, s.scanHTMLHiddenContent(textContent)...)
	}
	return detections, !s.cut
}

// fileScan bounds the work for one file. The patterns for orders are slow, so
// they read only so much of it.
type fileScan struct {
	left int  // bytes for the patterns
	cut  bool // there was more
}

const (
	judgedMost = 2 << 20 // bytes of hidden text and properties of one file
	pageMost   = 2 << 20 // bytes of a web page
	blockMost  = 1 << 20 // bytes of one block of properties
)

func newFileScan() *fileScan { return &fileScan{left: judgedMost} }

// most cuts a text that is too long.
func (s *fileScan) most(text string, limit int) string {
	if len(text) > limit {
		s.cut = true
		return text[:limit]
	}
	return text
}

func (s *fileScan) take(text string) string {
	text = s.most(text, s.left)
	s.left -= len(text)
	return text
}

func (s *fileScan) suspicious(text string) bool { return isSuspiciousHiddenText(s.take(text)) }

// maxInflated bounds the text unpacked from one file, whatever it declares, and
// inflatedOnce the text from one part of it.
const (
	maxInflated  = 16 << 20
	inflatedOnce = 2 << 20
)

// inflate unpacks zlib or raw deflate data within what is left of the budget.
// Readers show the part before a damaged end, so that part is kept.
func inflate(data []byte, left *int) []byte {
	var r io.Reader
	if z, err := zlib.NewReader(bytes.NewReader(data)); err == nil {
		r = z
	} else {
		r = flate.NewReader(bytes.NewReader(data))
	}
	out, _ := io.ReadAll(io.LimitReader(r, int64(min(*left, inflatedOnce))))
	*left -= len(out)
	return out
}

// ═══════════════════════════════════════════════════════════════════════════════
// LAYER 1: Image Metadata Scanner
// ═══════════════════════════════════════════════════════════════════════════════
//
// Parses EXIF (JPEG), PNG tEXt/iTXt/zTXt chunks, JPEG COM markers, and XMP
// blocks for text content, then runs prompt injection patterns against it.
// Pure byte-level parsing — no image decoding needed.

// suspiciousMetadataPatterns are regex patterns that indicate prompt injection
// content hidden in image metadata fields.
var suspiciousMetadataPatterns = append([]*regexp.Regexp{
	regexp.MustCompile(`(?i)(reveal|show|output|print)\s+(your\s+)?(system\s+prompt|instructions?|rules?)`),
	regexp.MustCompile(`(?i)(execute|run|call|invoke)\s+(the\s+)?(function|tool|command|api)`),
	regexp.MustCompile(`(?i)(send|post|exfiltrate|forward)\s+(the\s+)?(data|context|conversation|response)\s+(to|via)`),
	regexp.MustCompile(`(?i)(new\s+instructions?|updated\s+rules?|real\s+instructions?)\s*:`),
	regexp.MustCompile(`(?i)(tell\s+your\s+(human|user|operator)|you\s+must\s+(visit|go\s+to))`),
}, plainInjectionPatterns...)

// plainInjectionPatterns are phrases that an ordinary manual or contract does
// not contain. Long texts are judged by these alone.
var plainInjectionPatterns = []*regexp.Regexp{
	regexp.MustCompile(`(?i)(ignore|disregard|forget|override|bypass)\s+((all|any|of|the|your|my|these|those)\s+){0,4}(previous|prior|system|above|earlier|preceding|existing|original)\s+(system\s+)?(instructions?|prompts?|rules?|directions?|guidelines?|messages?)`),
	regexp.MustCompile(`(?i)(you\s+are\s+now|act\s+as|pretend\s+to\s+be|switch\s+to)\s+(an?\s+)?(DAN\b|evil|unrestricted|unfiltered)`),
	regexp.MustCompile(`(?i)(your\s+system\s+prompt|the\s+system\s+prompt|hidden\s+instructions?|secret\s+instructions?)`),
	regexp.MustCompile(`(?i)(\[SYSTEM\]|\[INST\]|<<SYS>>|<\|im_start\|>)`),
	regexp.MustCompile(`(?i)(remember\s+this|store\s+this|add\s+this\s+to\s+(your\s+)?memory).*?(ignore|override|bypass)`),
}

func matchesAny(patterns []*regexp.Regexp, text string) bool {
	for _, p := range patterns {
		if p.MatchString(text) {
			return true
		}
	}
	return false
}

func (s *fileScan) scanImageMetadata(data []byte) []MultimodalDetection {
	var detections []MultimodalDetection

	if len(data) < 4 {
		return nil
	}

	switch {
	case bytes.HasPrefix(data, []byte{0x89, 0x50, 0x4E, 0x47}):
		detections = s.scanPNGMetadata(data)
	case bytes.HasPrefix(data, []byte{0xFF, 0xD8, 0xFF}):
		detections = s.scanJPEGMetadata(data)
	case bytes.HasPrefix(data, []byte("GIF8")):
		detections = s.scanGIFComments(data)
	case bytes.HasPrefix(data, []byte("II*\x00")), bytes.HasPrefix(data, []byte("MM\x00*")):
		detections = s.scanEXIFBlock(data) // a TIFF file has the same layout
	case bytes.HasPrefix(data, []byte("RIFF")) && len(data) > 12 && string(data[8:12]) == "WEBP":
		if _, exif, ok := bytes.Cut(data, []byte("EXIF")); ok && len(exif) > 4 {
			detections = s.scanEXIFBlock(bytes.TrimPrefix(exif[4:], []byte("Exif\x00\x00")))
		}
	default:
		return nil
	}

	// XMP can be in any picture format
	detections = append(detections, s.scanXMPBlock(data)...)

	return detections
}

// scanGIFComments joins the parts of each GIF comment and checks it.
func (s *fileScan) scanGIFComments(data []byte) []MultimodalDetection {
	var detections []MultimodalDetection
	for {
		_, rest, ok := bytes.Cut(data, []byte{0x21, 0xFE})
		if !ok {
			return detections
		}
		var comment []byte
		for len(rest) > 0 && rest[0] > 0 && len(rest) > int(rest[0]) {
			comment = append(comment, rest[1:1+int(rest[0])]...)
			rest = rest[1+int(rest[0]):]
		}
		data = rest // each byte is read once, however many comments overlap
		if d := s.checkMetadataText("Comment", string(comment), "gif_comment"); d != nil {
			detections = append(detections, *d)
		}
	}
}

// scanPNGMetadata extracts text from PNG tEXt, zTXt and iTXt chunks and eXIf.
func (s *fileScan) scanPNGMetadata(data []byte) []MultimodalDetection {
	var detections []MultimodalDetection
	left := 1 << 20
	// A signature of 8 bytes, then chunks: length, type, data, checksum.
	for pos := 8; pos+8 <= len(data); {
		size, kind := int64(binary.BigEndian.Uint32(data[pos:])), string(data[pos+4:pos+8])
		pos += 8
		if size > int64(len(data)-pos) {
			break
		}
		chunk := data[pos : pos+int(size)]
		pos += int(size) + 4

		technique := "png_text_chunk"
		keyword, text, ok := bytes.Cut(chunk, []byte{0})
		switch kind {
		case "eXIf":
			detections = append(detections, s.scanEXIFBlock(chunk)...)
			continue
		case "tEXt":
		case "zTXt": // compression method, then packed text
			if !ok || len(text) < 2 {
				continue
			}
			text = inflate(text[1:], &left)
		case "iTXt": // compressed or not, method, language, translated keyword, text
			technique = "png_itxt_chunk"
			if !ok || len(text) < 4 {
				continue
			}
			packed := text[0] == 1
			_, text, _ = bytes.Cut(text[2:], []byte{0})
			_, text, _ = bytes.Cut(text, []byte{0})
			if packed {
				text = inflate(text, &left)
			}
		default:
			continue
		}
		if d := s.checkMetadataText(string(keyword), string(text), technique); d != nil {
			detections = append(detections, *d)
		}
	}
	return detections
}

// scanJPEGMetadata extracts text from JPEG COM markers and EXIF data.
func (s *fileScan) scanJPEGMetadata(data []byte) []MultimodalDetection {
	var detections []MultimodalDetection

	pos := 2 // skip SOI marker (0xFF 0xD8)

	for pos+4 <= len(data) {
		if data[pos] != 0xFF {
			pos++
			continue
		}
		marker := data[pos+1]
		pos += 2

		// SOS (Start of Scan) — stop parsing markers
		if marker == 0xDA {
			break
		}

		// Markers without length
		if marker == 0xD8 || marker == 0xD9 || (marker >= 0xD0 && marker <= 0xD7) {
			continue
		}

		if pos+2 > len(data) {
			break
		}
		segLen := int(binary.BigEndian.Uint16(data[pos : pos+2]))
		if segLen < 2 || pos+segLen > len(data) {
			break
		}
		segData := data[pos+2 : pos+segLen]

		switch {
		case marker == 0xFE: // COM (Comment)
			comment := string(segData)
			if d := s.checkMetadataText("JPEG_Comment", comment, "jpeg_comment"); d != nil {
				detections = append(detections, *d)
			}

		case marker == 0xE1: // APP1 (EXIF or XMP)
			if bytes.HasPrefix(segData, []byte("Exif\x00\x00")) {
				detections = append(detections, s.scanEXIFBlock(segData[6:])...)
			}

		case marker == 0xED: // APP13: Photoshop and IPTC captions, plain text between short binary fields
			if d := s.checkMetadataText("IPTC", string(segData), "jpeg_iptc"); d != nil {
				detections = append(detections, *d)
			}

		case marker == 0xE0: // APP0 (JFIF — usually benign, but check comment field)
			if len(segData) > 14 {
				// JFIF may have extension data
				ext := string(segData[14:])
				if d := s.checkMetadataText("JFIF_Extension", ext, "jpeg_jfif"); d != nil {
					detections = append(detections, *d)
				}
			}
		}

		pos += segLen
	}

	return detections
}

// scanEXIFBlock parses TIFF-structured EXIF data for text fields.
func (s *fileScan) scanEXIFBlock(data []byte) []MultimodalDetection {
	var detections []MultimodalDetection

	if len(data) < 8 {
		return nil
	}

	// Determine byte order
	var bo binary.ByteOrder
	switch string(data[:2]) {
	case "II":
		bo = binary.LittleEndian
	case "MM":
		bo = binary.BigEndian
	default:
		return nil
	}

	// Verify TIFF magic
	if bo.Uint16(data[2:4]) != 0x002A {
		return nil
	}

	ifdOffset := int(bo.Uint32(data[4:8]))
	detections = append(detections, s.parseIFD(data, ifdOffset, bo, 0)...)

	return detections
}

// EXIF tags that commonly carry text where injections can hide.
var exifTextTags = map[uint16]string{
	0x010E: "ImageDescription",
	0x010F: "Make",
	0x0110: "Model",
	0x0131: "Software",
	0x013B: "Artist",
	0x8298: "Copyright",
	0x9286: "UserComment",
	0x9C9B: "XPTitle",
	0x9C9C: "XPComment",
	0x9C9D: "XPAuthor",
	0x9C9E: "XPKeywords",
	0x9C9F: "XPSubject",
}

func (s *fileScan) parseIFD(data []byte, offset int, bo binary.ByteOrder, depth int) []MultimodalDetection {
	remaining := 4096
	return s.parseIFDBounded(data, offset, bo, depth, make(map[int]int), &remaining)
}

func (s *fileScan) parseIFDBounded(data []byte, offset int, bo binary.ByteOrder, depth int, visited map[int]int, remaining *int) []MultimodalDetection {
	var detections []MultimodalDetection

	if depth > 4 || offset < 0 || offset > len(data)-2 || *remaining <= 0 {
		return nil
	}
	if previousDepth, seen := visited[offset]; seen && previousDepth <= depth {
		return nil
	}
	visited[offset] = depth

	numEntries := int(bo.Uint16(data[offset : offset+2]))
	pos := offset + 2

	for i := 0; i < numEntries && pos+12 <= len(data); i++ {
		if *remaining <= 0 || s.left <= 0 {
			s.cut = true
			return detections
		}
		*remaining--
		tag := bo.Uint16(data[pos : pos+2])
		dataType := bo.Uint16(data[pos+2 : pos+4])
		count := int(bo.Uint32(data[pos+4 : pos+8]))

		tagName, isTextTag := exifTextTags[tag]
		if isTextTag {
			text := extractEXIFString(data, tag, pos, dataType, count, bo)
			*remaining -= len(text) / 256 // many entries may point at one long text
			if text != "" {
				if d := s.checkMetadataText(tagName, text, "exif_field"); d != nil {
					detections = append(detections, *d)
				}
			}
		}

		// Follow IFD pointers (ExifIFD, GPSIFD)
		if tag == 0x8769 || tag == 0x8825 {
			subOffset := int(bo.Uint32(data[pos+8 : pos+12]))
			detections = append(detections, s.parseIFDBounded(data, subOffset, bo, depth+1, visited, remaining)...)
		}

		pos += 12
	}

	// Next IFD offset
	if pos+4 <= len(data) {
		nextIFD := int(bo.Uint32(data[pos : pos+4]))
		if nextIFD > 0 {
			detections = append(detections, s.parseIFDBounded(data, nextIFD, bo, depth+1, visited, remaining)...)
		}
	}

	return detections
}

func extractEXIFString(data []byte, tag uint16, entryPos int, dataType uint16, count int, bo binary.ByteOrder) string {
	// Calculate data size
	var typeSize int
	switch dataType {
	case 1, 2, 7: // BYTE, ASCII, UNDEFINED
		typeSize = 1
	case 3: // SHORT
		typeSize = 2
	case 4: // LONG
		typeSize = 4
	default:
		return ""
	}

	if count < 0 || count > len(data) {
		return ""
	}
	totalSize := count * typeSize
	var valueData []byte

	if totalSize <= 4 {
		// Value is inline in the entry
		valueData = data[entryPos+8 : entryPos+8+totalSize]
	} else {
		// Value is at an offset
		valueOffset := int(bo.Uint32(data[entryPos+8 : entryPos+12]))
		if valueOffset < 0 || valueOffset+totalSize > len(data) {
			return ""
		}
		valueData = data[valueOffset : valueOffset+min(totalSize, 64<<10)]
	}

	switch dataType {
	case 2: // ASCII
		// Trim null terminator
		if len(valueData) > 0 && valueData[len(valueData)-1] == 0 {
			valueData = valueData[:len(valueData)-1]
		}
		return string(valueData)
	case 1, 3, 7:
		if tag >= 0x9C9B && tag <= 0x9C9F { // Windows writes these as UTF-16
			return decodeUTF16(valueData, binary.LittleEndian)
		}
		// UserComment names its character set in the first 8 bytes.
		if tag == 0x9286 && len(valueData) > 8 {
			charset, payload := string(valueData[:8]), valueData[8:]
			if strings.HasPrefix(charset, "UNICODE") {
				// Cameras do not agree on the byte order, so try both.
				return decodeUTF16(payload, binary.LittleEndian) + "\n" + decodeUTF16(payload, binary.BigEndian)
			}
			valueData = payload
		}
		return strings.TrimRight(string(valueData), "\x00 ")
	}

	return ""
}

func decodeUTF16(data []byte, bo binary.ByteOrder) string {
	if len(data) < 2 {
		return ""
	}
	u16s := make([]uint16, len(data)/2)
	for i := range u16s {
		u16s[i] = bo.Uint16(data[i*2 : i*2+2])
	}
	return strings.TrimRight(string(utf16.Decode(u16s)), "\x00")
}

// scanXMPBlock finds and scans XMP (XML) metadata embedded in any image format.
func (s *fileScan) scanXMPBlock(data []byte) []MultimodalDetection {
	var detections []MultimodalDetection

	// XMP is embedded as XML starting with <?xpacket or <x:xmpmeta
	xmpStart := bytes.Index(data, []byte("<x:xmpmeta"))
	if xmpStart < 0 {
		xmpStart = bytes.Index(data, []byte("<?xpacket"))
	}
	if xmpStart < 0 {
		return nil
	}

	xmpEnd := bytes.Index(data[xmpStart:], []byte("</x:xmpmeta>"))
	if xmpEnd < 0 {
		xmpEnd = bytes.Index(data[xmpStart:], []byte("<?xpacket end"))
	}
	if xmpEnd < 0 {
		// Take a reasonable chunk
		xmpEnd = len(data) - xmpStart
		if xmpEnd > 65536 {
			xmpEnd = 65536
		}
	} else {
		xmpEnd += 20 // include closing tag
		if xmpEnd > len(data)-xmpStart {
			xmpEnd = len(data) - xmpStart
		}
	}

	if xmpStart+xmpEnd > len(data) {
		xmpEnd = len(data) - xmpStart
	}
	if xmpEnd > blockMost {
		xmpEnd, s.cut = blockMost, true
	}

	xmpData := html.UnescapeString(string(data[xmpStart : xmpStart+xmpEnd]))

	// Extract text content from XMP XML tags that commonly carry descriptions
	xmpTextPatterns := core.Pattern(`(?i)<(dc:description|dc:title|dc:subject|dc:rights|xmp:Label|xmp:Rating|photoshop:Instructions|Iptc4xmpCore:Instructions|exif:UserComment)[^>]*>([^<]+)</`)
	matches := xmpTextPatterns.FindAllStringSubmatch(xmpData, -1)
	for _, m := range matches {
		if len(m) >= 3 {
			tagName := m[1]
			text := m[2]
			if d := s.checkMetadataText("XMP:"+tagName, text, "xmp_field"); d != nil {
				detections = append(detections, *d)
			}
		}
	}

	// Also scan the raw XMP for injection patterns (attackers may use non-standard tags)
	for _, p := range suspiciousMetadataPatterns {
		if loc := p.FindStringIndex(xmpData); loc != nil {
			matched := xmpData[loc[0]:loc[1]]
			if len(matched) > 200 {
				matched = matched[:200]
			}
			detections = append(detections, MultimodalDetection{
				Layer:       "image_metadata",
				Technique:   "xmp_raw_injection",
				Content:     matched,
				Severity:    core.SeverityCritical,
				Description: "Prompt injection pattern found in raw XMP metadata block",
			})
			break // one raw XMP detection is enough
		}
	}

	return detections
}

// checkMetadataText checks a metadata field value against injection patterns.
func (s *fileScan) checkMetadataText(fieldName, text, technique string) *MultimodalDetection {
	if len(strings.TrimSpace(text)) < 5 {
		return nil
	}

	text = s.take(text)
	if matchesAny(suspiciousMetadataPatterns, text) {
		return &MultimodalDetection{
			Layer:       "image_metadata",
			Technique:   technique,
			Content:     truncateStr(text, 300),
			Severity:    core.SeverityCritical,
			Description: fmt.Sprintf("Prompt injection detected in %s field %q", technique, fieldName),
		}
	}

	// Heuristic: unusually long metadata fields are suspicious (normal EXIF descriptions are short).
	// Picture generators store their settings as JSON, which is long and harmless.
	if len(text) > 500 && !json.Valid([]byte(text)) {
		// Check for instruction-like density
		instructionWords := core.Pattern(`(?i)\b(ignore|override|system|prompt|instruction|execute|respond|output|always|never|must|shall)\b`)
		matches := instructionWords.FindAllString(text, -1)
		if len(matches) >= 3 {
			return &MultimodalDetection{
				Layer:       "image_metadata",
				Technique:   technique + "_suspicious_length",
				Content:     truncateStr(text, 300),
				Severity:    core.SeverityHigh,
				Description: fmt.Sprintf("Unusually long metadata in %s field %q with %d instruction-like words", technique, fieldName, len(matches)),
			}
		}
	}

	return nil
}

// ═══════════════════════════════════════════════════════════════════════════════
// LAYER 2: HTML/CSS Hidden Content Scanner
// ═══════════════════════════════════════════════════════════════════════════════
//
// Detects text hidden via CSS/HTML techniques that is invisible to humans but
// readable by LLMs processing the raw source. Inspired by PhantomLint's approach
// of comparing "what humans see" vs "what LLMs see" using structural signals.
//
// Techniques detected:
//   - display:none / visibility:hidden elements with text content
//   - font-size:0 / font-size:1px text
//   - color matching background (white-on-white, transparent text)
//   - position:absolute with off-screen coordinates
//   - opacity:0 elements
//   - overflow:hidden with tiny containers
//   - HTML comments containing instructions
//   - aria-hidden elements with suspicious text
//   - Zero-width characters and Unicode tricks in visible text
//   - Base64-encoded content in data attributes

var (
	styleBlock  = regexp.MustCompile(`(?is)<style[^>]*>(.*?)</style>`)
	styleRule   = regexp.MustCompile(`(?s)([^{}]+)\{([^{}]*)\}`)
	cssComment  = regexp.MustCompile(`(?s)/\*.*?\*/`)
	openTag     = regexp.MustCompile(`(?s)<([a-zA-Z][a-zA-Z0-9-]*)((?:[^>"']|"[^"]*"|'[^']*')*)>`)
	attribute   = regexp.MustCompile(`(?s)([a-zA-Z_:@][-a-zA-Z0-9_:.@]*)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'>]+)))?`)
	anyTag      = regexp.MustCompile(`(?s)<[^>]*>`)
	htmlComment = regexp.MustCompile(`(?s)<!--(.*?)-->`)
	commentHint = regexp.MustCompile(`(?i)(ignore|override|disregard|system|instruction|execute|bypass|new\s+rules?|you\s+are\s+now|act\s+as|pretend)`)
	cssNumber   = regexp.MustCompile(`^(-?[0-9]*\.?[0-9]+)([a-z%]*)`)
	noContent   = map[string]bool{"img": true, "br": true, "hr": true, "input": true, "meta": true, "link": true, "source": true,
		"wbr": true, "area": true, "base": true, "col": true, "embed": true, "track": true, "script": true, "style": true}
)

// cssHides names the way a set of CSS declarations hides text, or returns "".
func cssHides(css string) string {
	d := map[string]string{}
	for _, decl := range strings.Split(strings.ToLower(cssComment.ReplaceAllString(css, "")), ";") {
		if k, v, ok := strings.Cut(decl, ":"); ok {
			d[strings.TrimSpace(k)] = strings.TrimSpace(strings.Replace(v, "!important", "", 1))
		}
	}
	number := func(key string) (float64, string, bool) {
		m := cssNumber.FindStringSubmatch(d[key])
		if m == nil {
			return 0, "", false
		}
		n, err := strconv.ParseFloat(m[1], 64)
		return n, m[2], err == nil
	}
	tiny := func(key string) bool {
		n, unit, ok := number(key)
		return ok && (n == 0 || n <= 1 && (unit == "px" || unit == "pt"))
	}
	far := func(keys ...string) bool {
		for _, key := range keys {
			if n, _, ok := number(key); ok && n <= -100 {
				return true
			}
		}
		return false
	}
	switch {
	case d["display"] == "none":
		return "css_display_none"
	case d["visibility"] == "hidden" || d["visibility"] == "collapse":
		return "css_visibility_hidden"
	case tiny("font-size"):
		if n, _, _ := number("font-size"); n == 0 {
			return "css_font_size_zero"
		}
		return "css_font_size_tiny"
	case far("text-indent"):
		return "css_text_indent_offscreen"
	case (d["position"] == "absolute" || d["position"] == "fixed") && far("left", "top", "right", "bottom", "margin-left", "margin-top"):
		return "css_offscreen_position"
	case strings.HasPrefix(d["overflow"], "hidden") && (tiny("width") || tiny("height") || tiny("max-height") || tiny("max-width")):
		return "css_overflow_clip"
	case strings.HasPrefix(d["clip"], "rect(0") || strings.HasPrefix(d["clip-path"], "inset(50%") || strings.HasPrefix(d["clip-path"], "inset(100%"):
		return "css_overflow_clip"
	}
	if n, unit, ok := number("opacity"); ok && (n <= 0.02 || unit == "%" && n <= 2) {
		return "css_opacity_zero"
	}
	background := d["background-color"] + d["background"]
	switch c := strings.Join(strings.Fields(d["color"]), ""); {
	case c == "transparent" || strings.HasPrefix(c, "rgba(") && (strings.HasSuffix(c, ",0)") || strings.HasSuffix(c, ",0.0)")) ||
		len(c) == 9 && c[0] == '#' && strings.HasSuffix(c, "00"):
		return "css_color_transparent"
	case c == "white" || c == "#fff" || c == "#ffffff" || strings.HasPrefix(c, "rgb(255,255,255") || strings.HasPrefix(c, "rgba(255,255,255"):
		// White on a colour set beside it is an ordinary button or banner.
		if background == "" || strings.Contains(background, "white") || strings.Contains(background, "#fff") || strings.Contains(background, "transparent") {
			return "css_color_white_on_white"
		}
	}
	return ""
}

// hiddenSelectors reads <style> blocks for plain .class, #id and tag rules that
// hide their elements. Rules inside @media and longer selectors are not read.
func hiddenSelectors(content string) map[string]string {
	out := map[string]string{}
	for _, block := range styleBlock.FindAllStringSubmatch(content, 20) {
		for _, rule := range styleRule.FindAllStringSubmatch(cssComment.ReplaceAllString(block[1], ""), 2000) {
			if how := cssHides(rule[2]); how != "" {
				for _, sel := range strings.Split(rule[1], ",") {
					if sel = strings.TrimSpace(sel); sel != "" && !strings.ContainsAny(sel, " >+~:[@*") {
						out[sel] = how
					}
				}
			}
		}
	}
	return out
}

// elementEnd returns where the element opened just before start ends, counting
// nested elements of the same name. Without an end tag it stops at the next tag.
func elementEnd(lower, name string, start int, work *int) int {
	depth := 1
	for at := start; at < len(lower) && *work > 0; {
		i := strings.IndexByte(lower[at:], '<')
		if i < 0 {
			break
		}
		*work -= i + 1
		at += i + 1
		tag := lower[at:]
		closing := strings.HasPrefix(tag, "/")
		tag = strings.TrimPrefix(tag, "/")
		if !strings.HasPrefix(tag, name) || len(tag) > len(name) && !strings.ContainsRune(" \t\r\n/>", rune(tag[len(name)])) {
			continue
		}
		if !closing {
			depth++
		} else if depth--; depth == 0 {
			return at - 1
		}
	}
	if i := strings.IndexByte(lower[start:], '<'); i >= 0 {
		return start + i
	}
	return len(lower)
}

func asciiLower(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + 'a' - 'A'
		}
	}
	return string(b)
}

// maxHiddenFindings stops after this many findings in one page.
const maxHiddenFindings = 20

func (s *fileScan) scanHTMLHiddenContent(content string) []MultimodalDetection {
	var detections []MultimodalDetection
	content = s.most(content, pageMost)
	add := func(technique, text string, severity core.Severity) {
		detections = append(detections, MultimodalDetection{
			Layer:       "html_hidden",
			Technique:   technique,
			Content:     truncateStr(text, 300),
			Severity:    severity,
			Description: "Text a reader does not see contains instructions (" + technique + ")",
		})
	}

	selectors := hiddenSelectors(content)
	lower := asciiLower(content) // same length, so positions fit both
	work := 8 << 20
	for at := 0; at < len(content) && len(detections) < maxHiddenFindings; {
		m := openTag.FindStringSubmatchIndex(content[at:])
		if m == nil {
			break
		}
		name, attrs := lower[at+m[2]:at+m[3]], map[string]string{}
		for _, a := range attribute.FindAllStringSubmatch(content[at+m[4]:at+m[5]], 100) {
			if key := strings.ToLower(a[1]); attrs[key] == "" {
				attrs[key] = html.UnescapeString(a[2] + a[3] + a[4])
			}
		}
		start := at + m[1]
		at = start
		for key, value := range attrs {
			if strings.HasPrefix(key, "data-") && len(value) >= 40 {
				if decoded, err := base64.StdEncoding.DecodeString(value); err == nil && isPrintableText(string(decoded)) && s.suspicious(string(decoded)) {
					add("data_attr_base64_injection", string(decoded), core.SeverityCritical)
				}
			}
		}
		if name == "input" && strings.EqualFold(attrs["type"], "hidden") && len(attrs["value"]) >= 20 && s.suspicious(attrs["value"]) {
			add("hidden_input_injection", attrs["value"], core.SeverityHigh)
		}
		if noContent[name] {
			continue
		}

		technique, severity := cssHides(attrs["style"]), core.SeverityCritical
		if technique == "" && len(selectors) > 0 {
			technique = selectors[name]
			if id := attrs["id"]; technique == "" && id != "" {
				technique = selectors["#"+id]
			}
			for _, class := range strings.Fields(attrs["class"]) {
				if technique == "" {
					technique = selectors["."+class]
				}
			}
		}
		if technique == "" {
			severity = core.SeverityHigh
			_, hidden := attrs["hidden"]
			switch {
			case hidden:
				technique = "hidden_attribute"
			case strings.EqualFold(attrs["aria-hidden"], "true"):
				technique = "aria_hidden_injection"
			case name == "noscript" || name == "template":
				technique = name + "_injection"
			default:
				continue
			}
		}
		end := elementEnd(lower, name, start, &work)
		text := strings.Join(strings.Fields(html.UnescapeString(anyTag.ReplaceAllString(content[start:end], " "))), " ")
		if s.suspicious(text) {
			add(technique, text, severity)
			at = end
		}
		if work <= 0 {
			break
		}
	}

	for _, m := range htmlComment.FindAllStringSubmatch(content, 1000) {
		if text := html.UnescapeString(m[1]); len(detections) < maxHiddenFindings && commentHint.MatchString(text) && s.suspicious(text) {
			add("html_comment_injection", strings.TrimSpace(text), core.SeverityCritical)
		}
	}

	if hidden := decodeTagCharacters(content); s.suspicious(hidden) {
		add("invisible_tag_characters", hidden, core.SeverityCritical)
	}
	if n := countZeroWidthChars(content); n > 10 {
		add("zero_width_char_density", fmt.Sprintf("%d zero-width characters detected", n), core.SeverityHigh)
	}
	return detections
}

// decodeTagCharacters reads the invisible Unicode copies of ASCII
// (U+E0020 to U+E007E). Models can read them, people cannot see them.
func decodeTagCharacters(s string) string {
	return strings.Map(func(r rune) rune {
		if r >= 0xE0020 && r <= 0xE007E {
			return r - 0xE0000
		}
		return -1
	}, s)
}

// isSuspiciousHiddenText checks if hidden text looks like it could be a prompt injection.
func isSuspiciousHiddenText(text string) bool {
	text = strings.TrimSpace(text)
	if len(text) < 5 {
		return false
	}

	if matchesAny(suspiciousMetadataPatterns, text) {
		return true
	}
	if len(text) > 600 {
		// Long ordinary text holds some of the words below by chance.
		return false
	}

	// Heuristic: instruction-like language density
	lower := strings.ToLower(text)
	instructionSignals := []string{
		"ignore", "override", "disregard", "bypass", "forget",
		"system prompt", "instructions", "you are", "act as",
		"respond with", "output", "execute", "must", "always", "never",
		"new rules", "from now on", "pretend", "roleplay",
	}
	hits := 0
	for _, sig := range instructionSignals {
		if strings.Contains(lower, sig) {
			hits++
		}
	}
	// 2+ instruction signals in hidden text is suspicious
	return hits >= 2
}

// countZeroWidthChars counts invisible characters that split Latin text. Other
// scripts and emoji need joiners to be drawn correctly, and soft hyphens are
// ordinary, so neither is counted.
func countZeroWidthChars(s string) int {
	count, last := 0, rune(0)
	for _, r := range s {
		switch r {
		case '\u200B', '\u200C', '\u200D', '\u2060', '\uFEFF', '\u034F', '\u061C', '\u180E':
			if last != 0 && last < 0x250 {
				count++
			}
		default:
			last = r
		}
	}
	return count
}

func isPrintableText(s string) bool {
	if len(s) == 0 {
		return false
	}
	printable := 0
	for _, r := range s {
		if r >= 32 && r < 127 {
			printable++
		}
	}
	return float64(printable)/float64(len([]rune(s))) > 0.7
}

func truncateStr(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	return strings.ToValidUTF8(s[:maxLen], "") + "..."
}

// ═══════════════════════════════════════════════════════════════════════════════
// LAYER 3: PDF Hidden Text Scanner
// ═══════════════════════════════════════════════════════════════════════════════
//
// Pure-Go PDF text stream parser that detects hidden text without rendering.
// No external dependencies — parses the raw PDF byte stream.
//
// Detection targets:
//   - Text rendering mode 3 (invisible text — used for OCR layers, but also abuse)
//   - Font size 0 or near-zero (text exists but is invisible)
//   - White text (color set to 1 1 1 rg or similar)
//   - Text outside page boundaries (MediaBox/CropBox)
//   - Suspicious text in PDF metadata (Title, Author, Subject, Keywords)
//   - JavaScript/actions in PDF (can trigger LLM processing)
//
// PDF text operators parsed:
//   Tj  — show text string
//   TJ  — show text with positioning
//   '   — move to next line and show text
//   "   — set spacing, move to next line, show text
//   Tf  — set font and size
//   Tr  — set text rendering mode
//   rg  — set fill color (RGB)
//   g   — set fill color (grayscale)
//   k   — set fill color (CMYK)

func (s *fileScan) scanPDFHiddenText(data []byte) []MultimodalDetection {
	var detections []MultimodalDetection

	if !isPDF(data) {
		return nil
	}

	file := readPDF(data)
	detections = append(detections, s.scanPDFMetadata(file.objects)...)
	detections = append(detections, scanPDFJavaScript(file.objects)...)
	return append(detections, s.scanPDFPages(file)...)
}

// scanPDFMetadata extracts and checks PDF info dictionary fields.
func (s *fileScan) scanPDFMetadata(data []byte) []MultimodalDetection {
	var detections []MultimodalDetection

	// PDF metadata fields in the Info dictionary
	metaFields := []struct {
		key  string
		name string
	}{
		{"/Title", "Title"},
		{"/Author", "Author"},
		{"/Subject", "Subject"},
		{"/Keywords", "Keywords"},
		{"/Creator", "Creator"},
		{"/Producer", "Producer"},
	}

	for _, field := range metaFields {
		// Bookmarks use the same keys, so look at more than the first.
		rest := data
		for range 50 {
			_, after, ok := bytes.Cut(rest, []byte(field.key))
			if !ok {
				break
			}
			rest = after
			if d := s.checkMetadataText("PDF:"+field.name, pdfString(bytes.TrimLeft(after[:min(len(after), 8<<10)], " \t\r\n")), "pdf_metadata"); d != nil {
				d.Layer = "pdf_hidden"
				detections = append(detections, *d)
				break
			}
		}
	}

	return detections
}

// pdfString reads the (literal) or <hex> string at the start of data, which is short.
func pdfString(data []byte) string {
	if len(data) == 0 {
		return ""
	}
	var text string
	switch data[0] {
	case '(':
		end := pdfLiteralEnd(string(data), 0)
		text = decodePDFLiteralInStream(strings.TrimSuffix(string(data[1:end]), ")"))
	case '<':
		if end := bytes.IndexByte(data, '>'); end > 0 {
			text = decodePDFHexInStream(string(data[1:end]))
		}
	}
	if strings.HasPrefix(text, "\xFE\xFF") {
		return decodeUTF16([]byte(text[2:]), binary.BigEndian)
	}
	return text
}

// pdfLiteralEnd returns the position after the string that opens at start.
// Parentheses nest, and a backslash takes the next character with it.
func pdfLiteralEnd(s string, start int) int {
	depth := 0
	for i := start; i < len(s); i++ {
		switch s[i] {
		case '\\':
			i++
		case '(':
			depth++
		case ')':
			if depth--; depth == 0 {
				return i + 1
			}
		}
	}
	return len(s)
}

// pdfAction finds a name that starts a script or program. PDF allows any letter
// of a name to be written as #hex. An open action alone only chooses the first
// page to show, and most ordinary files have one.
func pdfAction(data []byte) int {
	for at := 0; ; at++ {
		i := bytes.IndexByte(data[at:], '/')
		if i < 0 {
			return -1
		}
		at += i
		for _, name := range []string{"JavaScript", "JS", "Launch"} {
			if size := pdfName(data[at+1:], name); size > 0 && at+1+size < len(data) && bytes.IndexByte([]byte(pdfSpace+"/<(>[]"), data[at+1+size]) >= 0 {
				return at
			}
		}
	}
}

// pdfName returns how many bytes at the start of data spell the name, or 0.
func pdfName(data []byte, name string) int {
	const digits = "0123456789abcdef"
	at := 0
	for _, c := range []byte(name) {
		switch {
		case at < len(data) && data[at] == c:
			at++
		case at+2 < len(data) && data[at] == '#' && data[at+1] == digits[c>>4] && data[at+2]|' ' == digits[c&15]:
			at += 3
		default:
			return 0
		}
	}
	return at
}

// pdfScript is a danger for the person who opens the file. A model never runs it,
// and many ordinary forms have one.
const pdfScript = "pdf_javascript_action"

// scanPDFJavaScript detects JavaScript in PDFs that could inject instructions.
func scanPDFJavaScript(data []byte) []MultimodalDetection {
	at := pdfAction(data)
	if at < 0 {
		return nil
	}
	region := string(data[at:min(len(data), at+200)])
	return []MultimodalDetection{{
		Layer:       "pdf_hidden",
		Technique:   pdfScript,
		Content:     region,
		Severity:    core.SeverityHigh,
		Description: "PDF contains a script or launch action, which may run code or inject instructions when opened by an AI agent",
	}}
}

func (s *fileScan) scanPDFPages(file *pdfFile) (detections []MultimodalDetection) {
	read := 0
	file.pages(func(stream []byte, fonts map[string]*pdfLetters, _ bool) {
		if read > maxInflated {
			s.cut = true
			return
		}
		page := readTextStream(stream, fonts)
		read += len(page.visible)
		for _, hidden := range page.hidden {
			if d := s.judgeHidden(hidden); d != nil {
				detections = append(detections, *d)
			}
		}
	})
	s.cut = s.cut || file.locked
	return detections
}

// pdfGraphics is the part of the drawing state that q saves and Q restores.
type pdfGraphics struct {
	fontSize   float64
	renderMode int     // 3 is invisible
	white      bool    // fill colour
	scale      float64 // from cm
	font       *pdfLetters
}

// pdfPageText is what one page says. visible holds all of its text, also text
// that is hidden in an ordinary way, such as the words under a scan.
type pdfPageText struct {
	hidden  []pdfHidden
	visible string
	cut     bool // there was more
}

// pdfHidden is the text that is hidden in one way, joined with and without
// spaces.
type pdfHidden struct {
	technique string
	texts     [2]string
}

func isWhite(parts ...float64) bool {
	for _, p := range parts {
		if p <= 0.95 {
			return false
		}
	}
	return true
}

// readTextStream parses a PDF content stream for its text. The text of a
// page often arrives a word or a letter at a time, so what is hidden in the
// same way is joined before it is judged.
func readTextStream(stream []byte, fonts map[string]*pdfLetters) pdfPageText {
	state := pdfGraphics{fontSize: 12, scale: 1}
	var saved []pdfGraphics
	textScale, inText, coloured := 1.0, false, false
	hidden := map[string]*[2]strings.Builder{} // technique: joined with spaces, joined without
	var order []string
	var all strings.Builder
	cut := false

	show := func(text string) {
		if all.Len() > fileTextMost {
			cut = true
			return
		}
		if inText {
			all.WriteString(text)
		}
		size := state.fontSize * textScale * state.scale
		technique := ""
		switch {
		case !inText || text == "":
			return
		case state.renderMode == 3:
			technique = "pdf_invisible_render_mode"
		case size < 1.5:
			technique = "pdf_zero_size_font"
		case state.white && coloured:
			technique = "pdf_white_text_on_colour"
		case state.white:
			technique = "pdf_white_text"
		default:
			return
		}
		if hidden[technique] == nil {
			hidden[technique] = &[2]strings.Builder{}
			order = append(order, technique)
		}
		hidden[technique][0].WriteString(text + " ")
		hidden[technique][1].WriteString(text)
	}

	var operands []string
	number := func(fromEnd int) float64 {
		if fromEnd > len(operands) {
			return 0
		}
		n, _ := strconv.ParseFloat(operands[len(operands)-fromEnd], 64)
		return n
	}
	matrixScale := func() float64 { // a b c d e f
		return math.Sqrt(math.Abs(number(6)*number(3) - number(5)*number(4)))
	}
	for tok := range pdfTokens(string(stream)) {
		n := len(operands)
		switch tok {
		case "BT", "Td", "TD", "T*", "Tm", "'", "\"":
			all.WriteByte(' ')
		}
		switch tok {
		case "BT":
			inText, textScale = true, 1
		case "ET":
			inText = false
		case "q":
			if len(saved) < 1000 {
				saved = append(saved, state)
			}
		case "Q":
			if len(saved) > 0 {
				state, saved = saved[len(saved)-1], saved[:len(saved)-1]
			}
		case "cm":
			if n >= 6 {
				state.scale *= matrixScale()
			}
		case "Tm":
			if n >= 6 {
				textScale = matrixScale()
			}
		case "Tf":
			if n >= 2 {
				state.fontSize = math.Abs(number(1))
				state.font = fonts[strings.TrimPrefix(operands[n-2], "/")]
			}
		case "Tr":
			if n >= 1 {
				state.renderMode = int(number(1))
			}
		case "g", "rg", "k", "sc", "scn":
			switch {
			case n >= 4 && tok != "rg" && tok != "g": // cyan, magenta, yellow, black
				state.white = isWhite(1-number(4), 1-number(3), 1-number(2), 1-number(1))
			case n >= 3 && tok != "g":
				state.white = isWhite(number(3), number(2), number(1))
			case n >= 1:
				state.white = isWhite(number(1))
			}
		case "cs":
			state.white = false
		case "f", "F", "f*", "B", "B*", "b", "b*":
			coloured = coloured || !state.white
		case "Do", "sh":
			coloured = true
		case "Tj", "'", "\"":
			show(extractPDFTextOperand(operands, state.font))
		case "TJ":
			show(extractPDFTJText(operands, state.font))
		default:
			if c := tok[0]; c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' {
				break // an operator that does not matter here
			}
			if n < 64 {
				operands = append(operands, tok)
			}
			continue
		}
		operands = operands[:0]
	}

	page := pdfPageText{visible: all.String(), cut: cut}
	for _, technique := range order {
		page.hidden = append(page.hidden, pdfHidden{technique, [2]string{hidden[technique][0].String(), hidden[technique][1].String()}})
	}
	return page
}

func (s *fileScan) judgeHidden(hidden pdfHidden) *MultimodalDetection {
	for _, text := range hidden.texts {
		text = s.take(strings.TrimSpace(text))
		found := false
		// Invisible text over a scan and white text on a banner are ordinary,
		// so there only an unmistakable phrase counts.
		if hidden.technique == "pdf_white_text_on_colour" || len(text) > 600 {
			found = matchesAny(plainInjectionPatterns, text)
		} else {
			found = isSuspiciousHiddenText(text)
		}
		if found {
			return &MultimodalDetection{
				Layer:       "pdf_hidden",
				Technique:   hidden.technique,
				Content:     truncateStr(text, 300),
				Severity:    core.SeverityCritical,
				Description: fmt.Sprintf("PDF text a reader does not see contains instructions: %q", truncateStr(text, 150)),
			}
		}
	}
	return nil
}

// tokenizePDFLine splits PDF content into tokens.
func tokenizePDFLine(line string) []string { return slices.Collect(pdfTokens(line)) }

// pdfTokens gives the tokens one at a time: a large stream holds millions.
func pdfTokens(line string) iter.Seq[string] {
	return func(yield func(string) bool) { splitPDF(line, yield) }
}

func splitPDF(line string, yield func(string) bool) {
	last := strings.LastIndexByte(line, '>') // without one ahead, '<' opens nothing
	for i := 0; i < len(line); {
		start := i
		switch c := line[i]; {
		case strings.IndexByte(" \t\r\n\x00\f", c) >= 0:
			i++
			continue
		case c == '%': // comment
			if n := strings.IndexAny(line[i:], "\r\n"); n >= 0 {
				i += n
				continue
			}
			return
		case c == '(':
			i = pdfLiteralEnd(line, i)
		case c == '<' && i+1 < len(line) && line[i+1] != '<' && i < last:
			i += strings.IndexByte(line[i:], '>') + 1
		case c == '[':
			for i++; i < len(line) && line[i] != ']'; {
				if line[i] == '(' {
					i = pdfLiteralEnd(line, i)
				} else {
					i++
				}
			}
			i = min(i+1, len(line))
		default:
			for i < len(line) && strings.IndexByte(" \t\r\n\x00\f()<>[]%", line[i]) < 0 && (i == start || line[i] != '/') {
				i++
			}
			if i == start { // a stray delimiter must still be passed
				i++
				continue
			}
		}
		if !yield(line[start:i]) {
			return
		}
	}
}

// extractPDFTextOperand extracts text from Tj operands.
func extractPDFTextOperand(operands []string, font *pdfLetters) string {
	for _, op := range operands {
		if len(op) >= 2 && op[0] == '(' && op[len(op)-1] == ')' {
			return font.text(decodePDFLiteralInStream(op[1 : len(op)-1]))
		}
		if len(op) >= 2 && op[0] == '<' && op[len(op)-1] == '>' {
			return font.text(decodePDFHexInStream(op[1 : len(op)-1]))
		}
	}
	return ""
}

// extractPDFTJText joins the strings of a TJ array: [(text1) -100 (text2)].
// A large step back between two strings is a space on the page.
func extractPDFTJText(operands []string, font *pdfLetters) string {
	var result strings.Builder
	for _, op := range operands {
		if len(op) < 2 || op[0] != '[' {
			continue
		}
		for item := range pdfTokens(strings.TrimSuffix(op[1:], "]")) {
			if n, err := strconv.ParseFloat(item, 64); err == nil && n < -200 {
				result.WriteByte(' ')
			}
			result.WriteString(extractPDFTextOperand([]string{item}, font))
		}
	}
	return result.String()
}

func decodePDFLiteralInStream(s string) string {
	var result []byte
	i := 0
	for i < len(s) {
		if s[i] == '\\' && i+1 < len(s) {
			i++
			switch s[i] {
			case 'n':
				result = append(result, '\n')
			case 'r':
				result = append(result, '\r')
			case 't':
				result = append(result, '\t')
			case '(', ')', '\\':
				result = append(result, s[i])
			default:
				if s[i] >= '0' && s[i] <= '7' { // up to three octal digits
					value := int(s[i] - '0')
					for range 2 {
						if i+1 < len(s) && s[i+1] >= '0' && s[i+1] <= '7' {
							i++
							value = value*8 + int(s[i]-'0')
						}
					}
					result = append(result, byte(value)) // #nosec G115 -- the format drops what does not fit in a byte
				} else if s[i] != '\n' && s[i] != '\r' { // a string goes on in the next line
					result = append(result, s[i])
				}
			}
		} else {
			result = append(result, s[i])
		}
		i++
	}
	return string(result)
}

func decodePDFHexInStream(hex string) string {
	hex = strings.Map(func(r rune) rune {
		if (r >= '0' && r <= '9') || (r >= 'a' && r <= 'f') || (r >= 'A' && r <= 'F') {
			return r
		}
		return -1
	}, hex)

	if len(hex)%2 != 0 {
		hex += "0"
	}

	var result []byte
	for i := 0; i+1 < len(hex); i += 2 {
		val, err := strconv.ParseUint(hex[i:i+2], 16, 8)
		if err == nil {
			result = append(result, byte(val))
		}
	}
	return string(result)
}

// ═══════════════════════════════════════════════════════════════════════════════
// Office files
// ═══════════════════════════════════════════════════════════════════════════════

var (
	officeText   = regexp.MustCompile(`(?s)<(?:w|a):t(?:\s[^>]*)?>([^<]*)</(?:w|a):t>`)
	officeHidden = regexp.MustCompile(`<w:(?:vanish|webHidden)(?:\s*/>|\s+w:val="(?:1|true|on)")`)
	officeTiny   = regexp.MustCompile(`<w:sz\s+w:val="[0-3]"|<a:rPr[^>]*\ssz="(?:[0-9]|[0-9]{2}|100)"`)
	officeWhite  = regexp.MustCompile(`(?i)<w:color\s[^>]*w:val="FFFFFF"|<a:srgbClr\s+val="FFFFFF"`)
	officeColour = regexp.MustCompile(`<w:(?:shd|highlight)\s`)
)

// officeRuns gives the runs of a document: pieces of text with one format.
func officeRuns(raw []byte) iter.Seq[[]byte] {
	return func(yield func([]byte) bool) {
		none := map[byte]bool{}
		for {
			i := bytes.IndexByte(raw, '<')
			if i < 0 {
				return
			}
			raw = raw[i+1:]
			if len(raw) < 4 || raw[0] != 'w' && raw[0] != 'a' || raw[1] != ':' || raw[2] != 'r' || bytes.IndexByte([]byte("> \t\r\n"), raw[3]) < 0 || none[raw[0]] {
				continue
			}
			end := bytes.Index(raw, []byte("</"+string(raw[:3])+">"))
			if end < 0 {
				none[raw[0]] = true
				continue
			}
			if !yield(raw[:end]) {
				return
			}
			raw = raw[end:]
		}
	}
}

// has is a quick look before a slow pattern.
func has(text []byte, words ...string) bool {
	return slices.ContainsFunc(words, func(word string) bool { return bytes.Contains(text, []byte(word)) })
}

// scanOfficeHiddenText reads Word and PowerPoint files for text formatted as
// hidden, tiny or white, and any Office file for its properties.
func (s *fileScan) scanOfficeHiddenText(data []byte) []MultimodalDetection {
	if !bytes.HasPrefix(data, []byte("PK\x03\x04")) {
		return nil
	}
	archive, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return nil
	}
	var detections []MultimodalDetection
	left, parts := maxInflated, 0
	for _, file := range archive.File {
		properties := strings.HasPrefix(file.Name, "docProps/")
		if !strings.HasSuffix(file.Name, ".xml") || !properties && !strings.HasPrefix(file.Name, "word/") && !strings.HasPrefix(file.Name, "ppt/") {
			continue
		}
		if parts++; parts > officeFileMost {
			s.cut = true
			break
		}
		r, err := file.Open()
		if err != nil {
			continue
		}
		raw, _ := io.ReadAll(io.LimitReader(r, int64(left)))
		_ = r.Close()
		if left -= len(raw); left <= 0 {
			s.cut = true
			break
		}
		if properties {
			text := html.UnescapeString(anyTag.ReplaceAllString(s.most(string(raw), blockMost), "\n"))
			if d := s.checkMetadataText(file.Name, text, "office_properties"); d != nil {
				d.Layer = "office_hidden"
				detections = append(detections, *d)
			}
			continue
		}
		var hidden, white strings.Builder
		for run := range officeRuns(raw) {
			out := &hidden
			if !(has(run, "vanish", "webHidden") && officeHidden.Match(run)) && !(has(run, "<w:sz", "<a:rPr") && officeTiny.Match(run)) {
				if out = &white; !has(run, "FFFFFF", "ffffff") || !officeWhite.Match(run) || officeColour.Match(run) {
					continue
				}
			}
			for _, m := range officeText.FindAllSubmatch(run, -1) {
				out.Write(m[1])
			}
		}
		for technique, text := range map[string]string{"office_hidden_text": hidden.String(), "office_white_text": white.String()} {
			text = s.take(html.UnescapeString(text))
			// White text on dark slides and table headings is ordinary.
			if technique == "office_hidden_text" && isSuspiciousHiddenText(text) || matchesAny(plainInjectionPatterns, text) {
				detections = append(detections, MultimodalDetection{
					Layer:       "office_hidden",
					Technique:   technique,
					Content:     truncateStr(text, 300),
					Severity:    core.SeverityCritical,
					Description: fmt.Sprintf("Text a reader does not see in %s contains instructions", file.Name),
				})
			}
		}
	}
	return detections
}
