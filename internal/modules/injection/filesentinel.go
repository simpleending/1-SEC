package injection

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"math"
	"strings"

	"github.com/1sec-project/1sec/internal/core"
)

// FileSentinel looks for files that are not what they claim to be and for
// programs, scripts and exploit code hidden inside documents and media. Each
// check asks for enough structure that ordinary files stay quiet: office files
// and fonts are compressed, pictures hold long runs of one byte, and programs
// contain padding.
type FileSentinel struct{}

// FileFinding represents a suspicious finding in an uploaded file.
type FileFinding struct {
	Type        string
	Description string
	Severity    core.Severity
}

// knownMagic maps file extensions to the bytes such a file starts with.
var knownMagic = map[string][]byte{
	"png":   {0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A},
	"jpg":   {0xFF, 0xD8, 0xFF},
	"jpeg":  {0xFF, 0xD8, 0xFF},
	"gif":   {0x47, 0x49, 0x46, 0x38},
	"pdf":   {0x25, 0x50, 0x44, 0x46},
	"zip":   {0x50, 0x4B, 0x03, 0x04},
	"gz":    {0x1F, 0x8B},
	"bmp":   {0x42, 0x4D},
	"tiff":  {0x49, 0x49, 0x2A, 0x00}, // little-endian; fileKind also knows the others
	"webp":  {0x52, 0x49, 0x46, 0x46}, // RIFF header
	"jp2":   {0x00, 0x00, 0x00, 0x0C, 0x6A, 0x50, 0x20, 0x20, 0x0D, 0x0A, 0x87, 0x0A},
	"exe":   {0x4D, 0x5A},             // MZ header
	"elf":   {0x7F, 0x45, 0x4C, 0x46}, // ELF
	"class": {0xCA, 0xFE, 0xBA, 0xBE}, // Java class
}

// deepHeaderWindow is how much of the start of a file counts as its header.
const deepHeaderWindow = 2048

func extensions(list string) map[string]bool {
	out := map[string]bool{}
	for _, e := range strings.Fields(list) {
		out[e] = true
	}
	return out
}

var (
	pictureKinds = extensions("png jpg jpeg gif bmp tiff tif webp jp2")
	// A program behind one of these names is a disguise.
	documentNames = extensions("png jpg jpeg gif bmp tiff tif webp jp2 heic avif ico svg pdf doc docx xls xlsx ppt pptx " +
		"odt ods odp rtf txt csv log md json xml html htm eml mp3 mp4 m4a wav ogg flac mov avi mkv webm")
	// Programs and archives may contain other programs without hiding them.
	carrierNames = extensions("exe dll sys ocx drv com scr msi elf so dylib o a node pyd class jar war apk aar zip gz tgz tar 7z rar whl cab iso img dmg deb rpm nupkg vsix bin")
	textNames    = extensions("txt csv tsv json xml html htm svg js css log md yaml yml ini conf sql eml")
	officeNames  = extensions("docx xlsx pptx")
)

// fileKind names the content by its first bytes, or returns "".
func fileKind(data []byte) string {
	if _, ok := executableAt(data); ok {
		return "executable"
	}
	for _, magic := range []string{"MM\x00*", "II+\x00", "MM\x00+"} { // other TIFF forms
		if bytes.HasPrefix(data, []byte(magic)) {
			return "tiff"
		}
	}
	for _, ext := range []string{"png", "jpg", "gif", "pdf", "zip", "gz", "tiff", "jp2", "webp", "bmp"} {
		if bytes.HasPrefix(data, knownMagic[ext]) {
			return ext
		}
	}
	return ""
}

// Analyze inspects raw file bytes against the declared extension.
func (fs *FileSentinel) Analyze(data []byte, declaredExt, _ string) []FileFinding {
	if len(data) == 0 {
		return nil
	}
	ext := strings.ToLower(strings.TrimPrefix(declaredExt, "."))
	kind := fileKind(data)
	if ext == "" {
		ext = kind
	}
	var findings []FileFinding
	for _, f := range []*FileFinding{
		checkDeclaredType(data, ext, kind),
		checkEmbeddedExecutable(data, ext, kind),
		checkEmbeddedScript(data, kind),
		checkShellcode(data, ext, kind),
		checkEntropyAnomaly(data, ext),
		checkOversizedHeaders(data, kind),
		checkDeclaredLengths(data, ext, kind),
		checkArchiveTraversal(data, kind),
	} {
		if f != nil {
			findings = append(findings, *f)
		}
	}
	return findings
}

// checkArchiveTraversal finds Zip Slip: archive entries whose names contain
// ../ and would be written outside the folder they are unpacked to.
func checkArchiveTraversal(data []byte, kind string) *FileFinding {
	if kind != "zip" {
		return nil
	}
	for rest := data; ; {
		i := bytes.Index(rest, knownMagic["zip"])
		if i < 0 || len(rest) < i+30 {
			return nil
		}
		rest = rest[i:]
		n := int(binary.LittleEndian.Uint16(rest[26:28]))
		if n == 0 || len(rest) < 30+n {
			rest = rest[4:]
			continue
		}
		name := strings.ReplaceAll(string(rest[30:30+n]), `\`, "/")
		if strings.HasPrefix(name, "../") || strings.Contains(name, "/../") {
			return &FileFinding{
				Type:        "zip_slip_traversal",
				Description: "Archive entry contains path traversal (Zip Slip): " + name + ", may write files outside the extraction directory (ref: CVE-2025-69770)",
				Severity:    core.SeverityCritical,
			}
		}
		rest = rest[30+n:]
	}
}

// checkDeclaredType compares the name of a file with its content. One picture
// format named as another is common and harmless, so it is not reported.
func checkDeclaredType(data []byte, ext, kind string) *FileFinding {
	finding := func(severity core.Severity, actual string) *FileFinding {
		return &FileFinding{
			Type:        "polyglot_mismatch",
			Description: "File declared as " + ext + " but its content is " + actual,
			Severity:    severity,
		}
	}
	if kind == "executable" && documentNames[ext] {
		return finding(core.SeverityCritical, "a program")
	}
	if ext == "tif" {
		ext = "tiff"
	}
	magic, known := knownMagic[ext]
	if !known || kind == ext || pictureKinds[ext] && pictureKinds[kind] || kind == "executable" ||
		ext == "zip" && (bytes.HasPrefix(data, []byte("PK\x05\x06")) || bytes.HasPrefix(data, []byte("PK\x07\x08"))) {
		return nil
	}
	if bytes.HasPrefix(data, magic) {
		return nil
	}
	if len(data) < len(magic) {
		return &FileFinding{
			Type:        "polyglot_truncated",
			Description: "File too small for declared type " + ext + ", possibly cut off on purpose",
			Severity:    core.SeverityMedium,
		}
	}
	if kind != "" {
		return finding(core.SeverityMedium, kind)
	}
	head := bytes.ToLower(data[:min(len(data), deepHeaderWindow)])
	for _, script := range []string{"<?php", "<?=", "<%", "<script", "<html", "<!doctype html", "<svg", "#!/"} {
		if bytes.Contains(head, []byte(script)) {
			return finding(core.SeverityCritical, "a script or web page")
		}
	}
	return finding(core.SeverityMedium, "something else")
}

// checkEmbeddedExecutable looks for a complete program header inside a file
// that should not carry one.
func checkEmbeddedExecutable(data []byte, ext, kind string) *FileFinding {
	if carrierNames[ext] || kind == "executable" || kind == "zip" && !officeNames[ext] || kind == "gz" {
		return nil
	}
	for _, magic := range executableMagics {
		for at := 16; at < len(data); {
			i := bytes.Index(data[at:], []byte(magic))
			if i < 0 {
				break
			}
			at += i
			if name, ok := executableAt(data[at:]); ok {
				return &FileFinding{
					Type:        "embedded_executable",
					Description: fmt.Sprintf("%s found inside a %s file at offset %d", name, ext, at),
					Severity:    core.SeverityCritical,
				}
			}
			at++
		}
	}
	return nil
}

// checkEmbeddedScript finds a web shell hidden in a picture or PDF. A server
// that runs the upload as PHP ignores the picture around it.
func checkEmbeddedScript(data []byte, kind string) *FileFinding {
	if !pictureKinds[kind] && kind != "pdf" {
		return nil
	}
	if i := bytes.Index(bytes.ToLower(data), []byte("<?php")); i >= 0 {
		return &FileFinding{
			Type:        "embedded_script",
			Description: fmt.Sprintf("PHP code found inside a %s file at offset %d", kind, i),
			Severity:    core.SeverityCritical,
		}
	}
	return nil
}

var shellcodeSignatures = []struct{ pattern, name string }{
	{"\x31\xC0\x50\x68", "x86 shellcode prologue (xor eax,eax; push eax; push)"},
	{"\x48\x31\xC0\x48\x31\xFF", "x64 shellcode prologue (xor rax,rax; xor rdi,rdi)"},
	{"\x6A\x02\x58\xCD\x80", "Linux syscall (fork)"},
	{"\x6A\x3B\x58\x99", "Linux execve shellcode"},
	{"\x68\x2F\x2F\x73\x68", "push '//sh' (Linux shell spawn)"},
	{"\xFC\x48\x83\xE4\xF0\xE8", "x64 position-independent loader"},
	{"\xFC\xE8\x82\x00\x00\x00", "x86 position-independent loader"},
	{"\xD9\x74\x24\xF4", "x86 self-locating decoder"},
}

// sledFollowers is code that commonly comes right after a row of NOPs.
var sledFollowers = []string{"\x31\xC0", "\x31\xDB", "\x31\xC9", "\x31\xD2", "\x48\x31", "\xCD\x80", "\x0F\x05", "\xFC\xE8", "\xFC\x48", "\xD9\x74\x24"}

// checkShellcode scans for exploit code in documents and media. Programs are
// skipped, because the same bytes are ordinary there. A row of NOPs counts only
// when code follows it: in a picture the same bytes are a flat grey area.
func checkShellcode(data []byte, ext, kind string) *FileFinding {
	if carrierNames[ext] || kind == "executable" {
		return nil
	}
	report := func(name string, at int) *FileFinding {
		return &FileFinding{
			Type:        "shellcode_signature",
			Description: fmt.Sprintf("%s detected at offset %d", name, at),
			Severity:    core.SeverityCritical,
		}
	}
	for _, sig := range shellcodeSignatures {
		if i := bytes.Index(data, []byte(sig.pattern)); i >= 0 {
			return report(sig.name, i)
		}
	}
	sled := bytes.Repeat([]byte{0x90}, 16)
	for at := 0; ; {
		i := bytes.Index(data[at:], sled)
		if i < 0 {
			return nil
		}
		start, end := at+i, at+i
		for end < len(data) && data[end] == 0x90 {
			end++
		}
		next := data[end:min(len(data), end+4)]
		for _, code := range sledFollowers {
			if bytes.HasPrefix(next, []byte(code)) {
				return report("NOP sled (x86)", start)
			}
		}
		at = end
	}
}

// checkEntropyAnomaly flags a text file whose content looks encrypted. Office
// files, fonts, pictures and archives are always compressed, so the measure
// says nothing about them.
func checkEntropyAnomaly(data []byte, ext string) *FileFinding {
	if !textNames[ext] {
		return nil
	}
	if e := shannonEntropy(data); e > 7.5 {
		return &FileFinding{
			Type:        "high_entropy",
			Description: fmt.Sprintf("Content of this %s file looks encrypted or packed (entropy %.2f of 8)", ext, e),
			Severity:    core.SeverityHigh,
		}
	}
	return nil
}

// checkOversizedHeaders finds picture sizes no real picture has, which are used
// to overflow image parsers.
func checkOversizedHeaders(data []byte, kind string) *FileFinding {
	var width, height int64
	limit, severity := int64(65535), core.SeverityHigh
	switch {
	case kind == "png" && len(data) >= 24:
		width, height = int64(binary.BigEndian.Uint32(data[16:])), int64(binary.BigEndian.Uint32(data[20:]))
	case kind == "bmp" && len(data) >= 26 && data[14] != 12: // 12 is the old header with short fields
		// #nosec G115 -- the format stores signed sizes; a negative height is a picture stored top row first.
		width, height = int64(int32(binary.LittleEndian.Uint32(data[18:]))), int64(int32(binary.LittleEndian.Uint32(data[22:])))
		if height < 0 {
			height = -height
		}
	case kind == "gif" && len(data) >= 10:
		width, height = int64(binary.LittleEndian.Uint16(data[6:])), int64(binary.LittleEndian.Uint16(data[8:]))
		limit, severity = 10000, core.SeverityMedium
	}
	if width < 0 || width > limit || height > limit {
		return &FileFinding{
			Type:        "oversized_header",
			Description: fmt.Sprintf("%s with extreme dimensions (%dx%d), possible image parser exploit", strings.ToUpper(kind), width, height),
			Severity:    severity,
		}
	}
	return nil
}

// checkDeclaredLengths compares a length written in the file with the file.
func checkDeclaredLengths(data []byte, ext, kind string) *FileFinding {
	finding := func(text string) *FileFinding {
		return &FileFinding{Type: "deep_header_anomaly", Description: text, Severity: core.SeverityHigh}
	}
	switch {
	case kind == "pdf":
		head := data[:min(len(data), deepHeaderWindow)]
		_, after, ok := bytes.Cut(head, []byte("/Length "))
		if !ok {
			return nil
		}
		length := 0
		for i := 0; i < len(after) && after[i] >= '0' && after[i] <= '9' && length <= math.MaxInt32; i++ {
			length = length*10 + int(after[i]-'0')
		}
		if length > len(data)*32 {
			return finding("PDF stream length is far larger than the file, possible parser exploit")
		}
	case officeNames[ext] && kind == "zip" && len(data) >= 30:
		compressed, plain := binary.LittleEndian.Uint32(data[18:]), binary.LittleEndian.Uint32(data[22:])
		if advertisedSizeTooLarge(compressed, len(data)) || plain > 10<<20 && advertisedSizeTooLarge(plain, len(data)) {
			return finding("Office file declares an entry far larger than the file, possible archive bomb or parser exploit")
		}
	case (ext == "jp2" || ext == "jpx" || ext == "j2k") && len(data) >= 16 && string(data[4:8]) == "jP  ":
		if n := binary.BigEndian.Uint32(data); n == 0 || advertisedSizeTooLarge(n, len(data)) {
			return finding("JP2 signature box length does not fit the file, possible JPEG 2000 parser exploit")
		}
	}
	return nil
}

func advertisedSizeTooLarge(size uint32, inspectedLen int) bool {
	if inspectedLen < 0 {
		return true
	}
	// #nosec G115 -- inspectedLen is non-negative and originates from len(data).
	return uint64(size) > uint64(inspectedLen)*64
}

var executableMagics = []string{"MZ", "\x7FELF", "\xCA\xFE\xBA\xBE", "\xCF\xFA\xED\xFE", "\xCE\xFA\xED\xFE", "\xFE\xED\xFA\xCF", "\xFE\xED\xFA\xCE"}

// executableAt checks the header fields behind the first bytes, because the
// first bytes alone turn up by chance in any large file.
func executableAt(data []byte) (string, bool) {
	if len(data) < 64 {
		return "", false
	}
	machO := func(order binary.ByteOrder) bool {
		switch order.Uint32(data[4:]) &^ 0x01000000 { // the 64-bit flag
		case 7, 12, 18: // x86, ARM, PowerPC
			kind := order.Uint32(data[12:])
			return kind >= 1 && kind <= 12
		}
		return false
	}
	switch string(data[:4]) {
	case "\x7FELF":
		if data[4] >= 1 && data[4] <= 2 && data[5] >= 1 && data[5] <= 2 && data[6] == 1 {
			return "ELF binary", true
		}
	case "\xCA\xFE\xBA\xBE":
		if data[4] == 0 && data[5] == 0 && data[6] == 0 && data[7] >= 45 && data[7] <= 80 {
			return "Java class", true
		}
		if n := binary.BigEndian.Uint32(data[4:]); n >= 1 && n <= 16 && binary.BigEndian.Uint32(data[8:])&^0x01000000 <= 18 {
			return "Mach-O program for several processors", true
		}
	case "\xCF\xFA\xED\xFE", "\xCE\xFA\xED\xFE":
		return "Mach-O program", machO(binary.LittleEndian)
	case "\xFE\xED\xFA\xCF", "\xFE\xED\xFA\xCE":
		return "Mach-O program", machO(binary.BigEndian)
	}
	if data[0] == 'M' && data[1] == 'Z' {
		pe := int64(binary.LittleEndian.Uint32(data[0x3c:]))
		return "Windows program", pe > 0 && pe <= 4096 && pe+4 <= int64(len(data)) && string(data[pe:pe+4]) == "PE\x00\x00"
	}
	return "", false
}

func shannonEntropy(data []byte) float64 {
	if len(data) == 0 {
		return 0
	}
	var freq [256]float64
	for _, b := range data {
		freq[b]++
	}
	n := float64(len(data))
	entropy := 0.0
	for _, f := range freq {
		if f > 0 {
			p := f / n
			entropy -= p * math.Log2(p)
		}
	}
	return entropy
}
