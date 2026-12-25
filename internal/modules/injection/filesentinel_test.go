package injection

import (
	"archive/zip"
	"bytes"
	"encoding/binary"
	"math/rand"
	"strings"
	"testing"

	"github.com/1sec-project/1sec/internal/core"
)

func join(parts ...string) []byte { return []byte(strings.Join(parts, "")) }

func program(kind string) string {
	b := make([]byte, 512)
	switch kind {
	case "pe":
		copy(b, "MZ")
		b[0x3c] = 0x80
		copy(b[0x80:], "PE\x00\x00")
	case "elf":
		copy(b, "\x7FELF\x02\x01\x01")
	case "class":
		copy(b, "\xCA\xFE\xBA\xBE\x00\x00\x00\x41\x00\x20")
	case "macho": // a current Mac program, ARM
		copy(b, "\xCF\xFA\xED\xFE\x0C\x00\x00\x01\x00\x00\x00\x00\x02")
	case "fat":
		copy(b, "\xCA\xFE\xBA\xBE\x00\x00\x00\x02\x01\x00\x00\x07")
	}
	return string(b)
}

func zipFile(t *testing.T, names ...string) string {
	t.Helper()
	var buf bytes.Buffer
	z := zip.NewWriter(&buf)
	for _, n := range names {
		w, err := z.Create(n)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = w.Write(bytes.Repeat([]byte("<w:p>ordinary words</w:p>"), 200))
	}
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.String()
}

func TestFileSentinelFindsDisguisesAndPayloads(t *testing.T) {
	random := make([]byte, 90000)
	rand.New(rand.NewSource(1)).Read(random)
	noise := string(random)
	png := "\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x10\x00\x00\x00\x10" + strings.Repeat("\x01\x02\x03", 40)
	pdf := "%PDF-1.7\n1 0 obj\n<< /Length 40 >>\nstream\n" + strings.Repeat("words ", 9)
	office := zipFile(t, "[Content_Types].xml", "word/document.xml")
	huge := []byte(office)
	binary.LittleEndian.PutUint32(huge[22:], 4_000_000_000)
	bmp := func(width, height int32) []byte {
		b := make([]byte, 200)
		copy(b, "BM")
		b[14] = 40
		binary.LittleEndian.PutUint32(b[18:], uint32(width))
		binary.LittleEndian.PutUint32(b[22:], uint32(height))
		return b
	}
	for name, tc := range map[string]struct {
		ext      string
		data     []byte
		want     string
		severity core.Severity
	}{
		"program named as text":      {".txt", join(program("pe")), "polyglot_mismatch", core.SeverityCritical},
		"program named as picture":   {".PNG", join(program("elf")), "polyglot_mismatch", core.SeverityCritical},
		"Mac program named as PDF":   {".pdf", join(program("macho")), "polyglot_mismatch", core.SeverityCritical},
		"web shell named as picture": {".jpg", join("<?php system($_GET['c']); ?>"), "polyglot_mismatch", core.SeverityCritical},
		"web page named as picture":  {".gif", join("<html><script>alert(1)</script></html>"), "polyglot_mismatch", core.SeverityCritical},
		"PDF named as picture":       {".png", join(pdf), "polyglot_mismatch", core.SeverityMedium},
		"cut off picture":            {".png", join("\x89P"), "polyglot_truncated", core.SeverityMedium},
		"web shell inside picture":   {".gif", join("GIF89a\x10\x00\x10\x00", "<?PHP eval($_POST[1]);"), "embedded_script", core.SeverityCritical},
		"program after a stray MZ":   {".png", join(png, "MZ", noise[:3000], program("pe")), "embedded_executable", core.SeverityCritical},
		"Linux program in PDF":       {".pdf", join(pdf, program("elf")), "embedded_executable", core.SeverityCritical},
		"Java class in picture":      {".png", join(png, program("class")), "embedded_executable", core.SeverityCritical},
		"Mac program in picture":     {".png", join(png, program("macho")), "embedded_executable", core.SeverityCritical},
		"fat Mac program in picture": {".png", join(png, program("fat")), "embedded_executable", core.SeverityCritical},
		"NOP sled before code":       {".pdf", join(pdf, strings.Repeat("\x90", 60), "\x31\xC0\x50"), "shellcode_signature", core.SeverityCritical},
		"loader code":                {".doc", join("\xD0\xCF\x11\xE0", strings.Repeat("x", 90), "\xFC\x48\x83\xE4\xF0\xE8"), "shellcode_signature", core.SeverityCritical},
		"encrypted text file":        {".csv", join(noise), "high_entropy", core.SeverityHigh},
		"PNG size":                   {".png", join("\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x7f\xff\xff\xff\x00\x00\x00\x10"), "oversized_header", core.SeverityHigh},
		"BMP size":                   {".bmp", bmp(1<<30, 4), "oversized_header", core.SeverityHigh},
		"BMP negative width":         {".bmp", bmp(-5, 4), "oversized_header", core.SeverityHigh},
		"GIF size":                   {".gif", join("GIF89a\xff\xff\x10\x00"), "oversized_header", core.SeverityMedium},
		"PDF length":                 {".pdf", join("%PDF-1.7\n<< /Length 99999999999999999999999999 >>\nstream\n"), "deep_header_anomaly", core.SeverityHigh},
		"Office entry size":          {".docx", huge, "deep_header_anomaly", core.SeverityHigh},
		"Zip Slip":                   {".zip", join(zipFile(t, "a.txt", "../../evil.jsp")), "zip_slip_traversal", core.SeverityCritical},
		"Zip Slip, Windows form":     {"", join(zipFile(t, `x\..\..\evil.jsp`)), "zip_slip_traversal", core.SeverityCritical},
	} {
		found := (&FileSentinel{}).Analyze(tc.data, tc.ext, "")
		ok := false
		for _, f := range found {
			ok = ok || f.Type == tc.want && f.Severity == tc.severity
		}
		if !ok {
			t.Errorf("%s: wanted %s, got %+v", name, tc.want, found)
		}
	}

	grey := strings.Repeat("\x90", 5000) + strings.Repeat("\xCC", 5000)
	for name, tc := range map[string]struct {
		ext  string
		data []byte
	}{
		"Word file":                    {".docx", join(office)},
		"Excel file, first part large": {".xlsx", join(zipFile(t, "xl/sharedStrings.xml", "[Content_Types].xml"))},
		"web font":                     {".woff2", join("wOF2", noise)},
		"video":                        {".webm", join("\x1A\x45\xDF\xA3", noise)},
		"PDF with a large picture":     {".pdf", join("%PDF-1.7\n<< /Length 80000 >>\nstream\n", noise[:80000])},
		"picture with flat grey areas": {".bmp", append(bmp(100, 100), grey...)},
		"picture stored top row first": {".bmp", bmp(40, -40)},
		"big-endian TIFF":              {".tiff", join("MM\x00*", noise[:500])},
		"JPEG named as PNG":            {".png", join("\xFF\xD8\xFF\xE0", noise[:500])},
		"Windows program":              {".exe", join(program("pe"), grey, "\x31\xC0\x50\x68")},
		"library without a name":       {"", join(program("elf"), grey)},
		"installer in an archive":      {".zip", join(zipFile(t, "setup.exe"), program("pe"))},
		"empty archive":                {".zip", join("PK\x05\x06", strings.Repeat("\x00", 18))},
		"archive name with dots":       {".zip", join(zipFile(t, "notes..old/a.txt", "v1../b"))},
		"plain text":                   {".txt", join(strings.Repeat("The quick brown fox. ", 200))},
	} {
		if found := (&FileSentinel{}).Analyze(tc.data, tc.ext, ""); len(found) > 0 {
			t.Errorf("%s: ordinary file reported %+v", name, found)
		}
	}
}

func FuzzFileSentinel(f *testing.F) {
	for _, kind := range []string{"pe", "elf", "class", "macho", "fat"} {
		f.Add([]byte(program(kind)), ".png")
	}
	f.Add([]byte("PK\x03\x04"+strings.Repeat("\x00", 40)), ".docx")
	f.Add([]byte("%PDF-1.7 /Length 9"), "pdf")
	f.Add([]byte("BM"+strings.Repeat("\x90", 30)), "")
	f.Fuzz(func(_ *testing.T, data []byte, ext string) { (&FileSentinel{}).Analyze(data, ext, "") })
}
